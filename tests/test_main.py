"""Testes do Segurança do Linux — sem rede, sem sudo, sem tocar no sistema."""

import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

CAMINHO = Path(__file__).resolve().parents[1] / "src" / "main.py"
spec = importlib.util.spec_from_file_location("seguranca_main", CAMINHO)
main_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(main_mod)

PASSWD_OK = """\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
alisson:x:1000:1000:Alisson:/home/alisson:/bin/bash
"""
PASSWD_RUIM = PASSWD_OK + "backdoor:x:0:0::/root:/bin/bash\nsemsenha::1001:1001::/home/x:/bin/bash\n"


def rodar(argv):
    saida, erros = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(saida), contextlib.redirect_stderr(erros):
        codigo = main_mod.main(argv)
    return codigo, saida.getvalue(), erros.getvalue()


def montar_raiz(tmp, passwd=PASSWD_OK, sshd="PermitRootLogin no\n"
                "PasswordAuthentication no\n", shadow_modo=0o640):
    raiz = Path(tmp)
    (raiz / "etc/ssh").mkdir(parents=True)
    (raiz / "etc/passwd").write_text(passwd, encoding="utf-8")
    os.chmod(raiz / "etc/passwd", 0o644)
    (raiz / "etc/shadow").write_text("conteudo-que-nao-deve-ser-lido\n",
                                     encoding="utf-8")
    os.chmod(raiz / "etc/shadow", shadow_modo)
    (raiz / "etc/ssh/sshd_config").write_text(sshd, encoding="utf-8")
    (raiz / "proc/net").mkdir(parents=True)
    (raiz / "proc/net/tcp").write_text(
        "  sl  local_address rem_address   st\n"
        "   0: 0100007F:0277 00000000:0000 0A\n"   # 127.0.0.1:631 LISTEN
        "   1: 00000000:0016 00000000:0000 0A\n"   # 0.0.0.0:22 LISTEN
        "   2: 0100007F:0CEA 00000000:0000 01\n",  # conexão, não escuta
        encoding="utf-8")
    (raiz / "proc/sys/kernel").mkdir(parents=True)
    (raiz / "proc/sys/kernel/randomize_va_space").write_text("2\n")
    return raiz


class TestParsers(unittest.TestCase):
    def test_passwd_ok_e_ruim(self):
        dados = main_mod.analisar_passwd(PASSWD_OK)
        self.assertEqual(dados["uid_zero"], ["root"])
        self.assertEqual(dados["sem_senha"], [])
        self.assertEqual(dados["contas_login"], ["alisson"])
        ruim = main_mod.analisar_passwd(PASSWD_RUIM)
        self.assertIn("backdoor", ruim["uid_zero"])
        self.assertEqual(ruim["sem_senha"], ["semsenha"])

    def test_sshd_primeira_ocorrencia_e_match(self):
        config = main_mod.analisar_sshd(
            "# comentário\nPermitRootLogin yes\nPermitRootLogin no\n"
            "PasswordAuthentication=no\nMatch User x\n  PasswordAuthentication yes\n")
        self.assertEqual(config["permitrootlogin"], "yes")
        self.assertEqual(config["passwordauthentication"], "no")

    def test_proc_net_tcp(self):
        portas = main_mod.analisar_proc_net_tcp(
            "cabecalho\n 0: 0100007F:0277 00000000:0000 0A\n"
            " 1: 00000000:0CEA 00000000:0000 0A\n"
            " 2: 0100007F:0016 00000000:0000 01\n")
        self.assertEqual(portas, [{"ip": "127.0.0.1", "porta": 631},
                                  {"ip": "0.0.0.0", "porta": 3306}])

    def test_pontuar(self):
        verificacoes = [{"status": s} for s in
                        ("ok", "critico", "alerta", "info", "nao_verificado")]
        score, _ = main_mod.pontuar(verificacoes)
        self.assertEqual(score, 72)


class TestAuditoriaEmRaizFicticia(unittest.TestCase):
    def test_sistema_bom(self):
        with tempfile.TemporaryDirectory() as tmp:
            resultado = main_mod.auditar(montar_raiz(tmp))
            por_id = {v["id"]: v for v in resultado["verificacoes"]}
            self.assertEqual(por_id["uid_zero"]["status"], "ok")
            self.assertEqual(por_id["shadow"]["status"], "ok")
            self.assertEqual(por_id["ssh_root"]["status"], "ok")
            self.assertEqual(por_id["aslr"]["status"], "ok")
            # Firewall/atualizações ausentes na raiz fictícia: honestos.
            self.assertEqual(por_id["firewall"]["status"], "alerta")
            self.assertEqual(por_id["atualizacoes"]["status"],
                             "nao_verificado")
            self.assertNotIn("conteudo-que-nao-deve-ser-lido",
                             json.dumps(resultado))

    def test_sistema_ruim(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = montar_raiz(
                tmp, passwd=PASSWD_RUIM, shadow_modo=0o644,
                sshd="PermitRootLogin yes\nPasswordAuthentication yes\n")
            resultado = main_mod.auditar(raiz)
            por_id = {v["id"]: v for v in resultado["verificacoes"]}
            self.assertEqual(por_id["uid_zero"]["status"], "critico")
            self.assertEqual(por_id["sem_senha"]["status"], "critico")
            self.assertEqual(por_id["shadow"]["status"], "critico")
            self.assertEqual(por_id["ssh_root"]["status"], "critico")
            self.assertEqual(por_id["ssh_senha"]["status"], "alerta")
            self.assertLess(resultado["score"], 50)


class TestCli(unittest.TestCase):
    def test_simular_texto_e_json(self):
        codigo, saida, _ = rodar(["--simular"])
        self.assertEqual(codigo, 0)
        self.assertIn("SIMULAÇÃO", saida)
        self.assertIn("Score de segurança:", saida)
        self.assertIn("Nada foi modificado", saida)
        codigo, saida, _ = rodar(["--simular", "--formato", "json"])
        dados = json.loads(saida)
        self.assertTrue(dados["simulado"])
        self.assertEqual(dados["score"], 100 - 20 - 8 * 3)

    def test_raiz_ficticia_e_saida(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = montar_raiz(tmp)
            relatorio = Path(tmp) / "relatorio.txt"
            codigo, saida, _ = rodar(["--raiz", str(raiz),
                                      "--saida", str(relatorio)])
            self.assertEqual(codigo, 0)
            self.assertIn("127.0.0.1:631", saida)
            self.assertIn("Score", relatorio.read_text(encoding="utf-8"))

    def test_erros_claros(self):
        for argv, trecho in [
            (["--raiz", "/nao/existe"], "raiz não encontrada"),
            (["--sshd-config", "/nao/existe.conf"], "sshd_config"),
        ]:
            codigo, _, erros = rodar(argv)
            self.assertEqual(codigo, 2, argv)
            self.assertIn(trecho, erros, argv)


if __name__ == "__main__":
    unittest.main()
