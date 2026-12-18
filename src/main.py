#!/usr/bin/env python3
"""Segurança do Linux — auditoria educacional, SOMENTE LEITURA.

Verifica itens básicos de endurecimento (hardening) do seu próprio Linux:
permissões de /etc/passwd e /etc/shadow (só as permissões — o conteúdo do
shadow NUNCA é lido), usuários com UID 0, contas sem senha detectáveis no
/etc/passwd, configurações do SSH, presença de firewall, atualizações
pendentes detectáveis sem rede, portas em escuta (via /proc/net/tcp) e ASLR.

USO ÉTICO OBRIGATÓRIO: rode somente no seu próprio sistema ou com autorização
expressa e documentada. A ferramenta NUNCA modifica nada, nunca pede sudo,
não acessa a rede e não coleta senhas. Para estudar em qualquer sistema
operacional, use ``--simular`` (dados fictícios).

Somente biblioteca padrão do Python 3.10+. Nenhuma dependência externa.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import stat
import sys
from pathlib import Path

AVISO_ETICO = (
    "USO ÉTICO: auditoria educacional e defensiva, SOMENTE LEITURA, do seu "
    "próprio Linux (ou com autorização expressa). Nada é modificado, sudo "
    "nunca é pedido e o conteúdo de /etc/shadow nunca é lido."
)

# Portas sensíveis se estiverem escutando fora do localhost.
PORTAS_SENSIVEIS = {
    21: "FTP", 23: "Telnet", 3306: "MySQL", 5432: "PostgreSQL",
    6379: "Redis", 27017: "MongoDB", 3389: "RDP", 5900: "VNC",
}
SHELLS_LOGIN = {"/bin/bash", "/bin/sh", "/bin/zsh", "/bin/fish",
                "/usr/bin/bash", "/usr/bin/zsh", "/usr/bin/fish"}


def _verificacao(id_: str, titulo: str, status: str, detalhe: str,
                 recomendacao: str = "") -> dict:
    """status: ok | alerta | critico | info | nao_verificado."""
    return {"id": id_, "titulo": titulo, "status": status,
            "detalhe": detalhe, "recomendacao": recomendacao}


def pontuar(verificacoes: list[dict]) -> tuple[int, str]:
    """Score 0-100: crítico desconta 20, alerta desconta 8."""
    score = 100
    for v in verificacoes:
        if v["status"] == "critico":
            score -= 20
        elif v["status"] == "alerta":
            score -= 8
    score = max(0, score)
    if score >= 90:
        faixa = "bom"
    elif score >= 70:
        faixa = "razoável — há pontos para melhorar"
    elif score >= 50:
        faixa = "frágil — corrija os alertas"
    else:
        faixa = "crítico — corrija os itens críticos primeiro"
    return score, faixa


# --- Parsers puros (testáveis sem tocar no sistema) --------------------------

def analisar_passwd(texto: str) -> dict:
    """Extrai UID 0, contas sem senha e contas de login do /etc/passwd.

    Só o campo de senha do passwd é olhado: vazio = sem senha; 'x' = senha
    guardada no shadow (cujo conteúdo esta ferramenta nunca lê).
    """
    uid_zero, sem_senha, contas_login = [], [], []
    total = 0
    for linha in texto.splitlines():
        linha = linha.strip()
        if not linha or linha.startswith("#"):
            continue
        campos = linha.split(":")
        if len(campos) < 7:
            continue
        nome, senha, uid, shell = campos[0], campos[1], campos[2], campos[6]
        total += 1
        if uid == "0":
            uid_zero.append(nome)
        if senha == "":
            sem_senha.append(nome)
        if shell in SHELLS_LOGIN and uid.isdigit() and int(uid) >= 1000:
            contas_login.append(nome)
    return {"total": total, "uid_zero": uid_zero, "sem_senha": sem_senha,
            "contas_login": contas_login}


def analisar_sshd(texto: str) -> dict:
    """Lê diretivas globais do sshd_config (primeira ocorrência vale)."""
    config: dict[str, str] = {}
    for linha in texto.splitlines():
        linha = linha.strip()
        if not linha or linha.startswith("#"):
            continue
        if linha.lower().startswith("match "):
            break  # daqui em diante são regras condicionais, não globais
        partes = linha.replace("=", " ", 1).split(None, 1)
        if len(partes) == 2:
            chave = partes[0].lower()
            if chave not in config:
                config[chave] = partes[1].strip()
    return config


def _decodificar_ipv4(hex_ip: str) -> str:
    """192.0.2.1 aparece em /proc/net/tcp como 010200C0 (little-endian)."""
    octetos = [str(int(hex_ip[i:i + 2], 16)) for i in (6, 4, 2, 0)]
    return ".".join(octetos)


def analisar_proc_net_tcp(texto: str, ipv6: bool = False) -> list[dict]:
    """Portas em escuta (estado 0A = LISTEN) de /proc/net/tcp(6)."""
    portas = []
    for linha in texto.splitlines()[1:]:  # pula o cabeçalho
        campos = linha.split()
        if len(campos) < 4 or campos[3] != "0A":
            continue
        ip_hex, porta_hex = campos[1].rsplit(":", 1)
        if ipv6:
            ip = "::1" if ip_hex == "00000000000000000000000001000000" else \
                ("::" if set(ip_hex) == {"0"} else "ipv6")
        else:
            ip = _decodificar_ipv4(ip_hex)
        portas.append({"ip": ip, "porta": int(porta_hex, 16)})
    return sorted(portas, key=lambda p: (p["porta"], p["ip"]))


# --- Coleta somente leitura ---------------------------------------------------

def _modo_octal(caminho: Path) -> str | None:
    try:
        return oct(stat.S_IMODE(caminho.stat().st_mode))
    except OSError:
        return None


def _check_permissoes(raiz: Path) -> list[dict]:
    verificacoes = []
    passwd = raiz / "etc/passwd"
    modo = _modo_octal(passwd)
    if modo is None:
        verificacoes.append(_verificacao(
            "passwd", "Permissões de /etc/passwd", "nao_verificado",
            "/etc/passwd não encontrado ou inacessível."))
    else:
        gravavel = int(modo, 8) & 0o022
        verificacoes.append(_verificacao(
            "passwd", "Permissões de /etc/passwd",
            "critico" if gravavel else "ok",
            f"modo {modo}" + (" — gravável por grupo/outros!" if gravavel
                              else " (esperado 0o644)."),
            "chmod 644 /etc/passwd (como administrador) se estiver diferente."
            if gravavel else ""))
    # Shadow: SOMENTE stat (permissões). O conteúdo nunca é aberto/lido.
    shadow = raiz / "etc/shadow"
    modo = _modo_octal(shadow)
    if modo is None:
        verificacoes.append(_verificacao(
            "shadow", "Permissões de /etc/shadow", "nao_verificado",
            "/etc/shadow não encontrado ou sem permissão de stat. "
            "O conteúdo nunca é lido por esta ferramenta."))
    else:
        exposto = int(modo, 8) & 0o007  # qualquer acesso de "outros"
        verificacoes.append(_verificacao(
            "shadow", "Permissões de /etc/shadow",
            "critico" if exposto else "ok",
            f"modo {modo} (esperado 0o640 ou mais restrito); conteúdo não lido.",
            "Restrinja para root:shadow 640 — hashes de senha expostos podem "
            "ser quebrados offline." if exposto else ""))
    sudoers = raiz / "etc/sudoers"
    modo = _modo_octal(sudoers)
    if modo is not None:
        exposto = int(modo, 8) & 0o027
        verificacoes.append(_verificacao(
            "sudoers", "Permissões de /etc/sudoers",
            "alerta" if exposto else "ok",
            f"modo {modo} (esperado 0o440); conteúdo não lido.",
            "chmod 440 /etc/sudoers se estiver diferente." if exposto else ""))
    return verificacoes


def _check_contas(raiz: Path) -> list[dict]:
    passwd = raiz / "etc/passwd"
    try:
        dados = analisar_passwd(passwd.read_text(encoding="utf-8",
                                                 errors="replace"))
    except OSError:
        return [_verificacao("contas", "Contas de usuário", "nao_verificado",
                             "/etc/passwd ilegível para o seu usuário.")]
    extras = [u for u in dados["uid_zero"] if u != "root"]
    verificacoes = [_verificacao(
        "uid_zero", "Usuários com UID 0 (poder de root)",
        "critico" if extras else "ok",
        f"UID 0: {', '.join(dados['uid_zero']) or 'nenhum'}"
        + (f" — além do root: {', '.join(extras)}!" if extras else "."),
        "Conta extra com UID 0 é backdoor clássico: investigue e remova."
        if extras else "")]
    verificacoes.append(_verificacao(
        "sem_senha", "Contas sem senha (campo vazio no passwd)",
        "critico" if dados["sem_senha"] else "ok",
        (f"Sem senha: {', '.join(dados['sem_senha'])}."
         if dados["sem_senha"] else
         "Nenhuma conta com campo de senha vazio. Contas com 'x' guardam a "
         "senha no shadow, que não é lido aqui — senhas vazias lá dentro "
         "não são detectáveis sem privilégio."),
        "Defina senha forte ou bloqueie a conta (usermod -L)." 
        if dados["sem_senha"] else ""))
    verificacoes.append(_verificacao(
        "contas_login", "Contas humanas com shell de login", "info",
        f"{len(dados['contas_login'])} conta(s) (UID >= 1000): "
        f"{', '.join(dados['contas_login']) or 'nenhuma'}; "
        f"{dados['total']} contas no total."))
    return verificacoes


def _check_ssh(raiz: Path, sshd_config: str | None) -> list[dict]:
    caminho = Path(sshd_config) if sshd_config else raiz / "etc/ssh/sshd_config"
    try:
        config = analisar_sshd(caminho.read_text(encoding="utf-8",
                                                 errors="replace"))
    except OSError:
        return [_verificacao(
            "ssh", "Configuração do SSH", "nao_verificado",
            f"{caminho} não encontrado/ilegível (SSH pode não estar "
            "instalado, ou use --sshd-config ARQUIVO).")]
    verificacoes = []
    root_login = config.get("permitrootlogin", "").lower()
    if root_login == "yes":
        status, detalhe = "critico", "PermitRootLogin yes — root pode logar direto por senha/chave."
    elif root_login in ("prohibit-password", "forced-commands-only"):
        status, detalhe = "ok", f"PermitRootLogin {root_login}."
    elif root_login == "no":
        status, detalhe = "ok", "PermitRootLogin no."
    else:
        status, detalhe = "alerta", ("PermitRootLogin não definido no arquivo "
                                     "(vale o padrão da distribuição).")
    verificacoes.append(_verificacao(
        "ssh_root", "SSH: login direto de root", status, detalhe,
        "Defina PermitRootLogin no e use usuário comum + sudo."
        if status != "ok" else ""))
    senha = config.get("passwordauthentication", "").lower()
    if senha == "yes":
        status, detalhe = "alerta", "PasswordAuthentication yes — login por senha ativo (alvo de força bruta)."
    elif senha == "no":
        status, detalhe = "ok", "PasswordAuthentication no (só chaves)."
    else:
        status, detalhe = "alerta", ("PasswordAuthentication não definido "
                                     "(padrão comum: yes).")
    verificacoes.append(_verificacao(
        "ssh_senha", "SSH: login por senha", status, detalhe,
        "Prefira chaves SSH e defina PasswordAuthentication no."
        if status != "ok" else ""))
    porta = config.get("port", "22 (padrão)")
    verificacoes.append(_verificacao(
        "ssh_porta", "SSH: porta", "info", f"Port {porta}."))
    return verificacoes


def _check_firewall(raiz: Path) -> dict:
    sinais = []
    ufw_conf = raiz / "etc/ufw/ufw.conf"
    try:
        if "ENABLED=yes" in ufw_conf.read_text(encoding="utf-8",
                                               errors="replace"):
            sinais.append("ufw habilitado (etc/ufw/ufw.conf)")
    except OSError:
        pass
    for rel, nome in [("etc/nftables.conf", "nftables.conf presente"),
                      ("etc/iptables/rules.v4", "regras iptables salvas"),
                      ("etc/firewalld/firewalld.conf", "firewalld presente")]:
        if (raiz / rel).exists():
            sinais.append(nome)
    if str(raiz) == "/":  # só procura comandos no sistema real, sem executar
        for comando in ("ufw", "nft", "iptables", "firewall-cmd"):
            if shutil.which(comando):
                sinais.append(f"comando '{comando}' instalado")
    if sinais:
        return _verificacao(
            "firewall", "Firewall", "info",
            "Sinais encontrados: " + "; ".join(sinais) + ". Presença não "
            "garante que está ativo — confirme com o gerenciador da sua distro.")
    return _verificacao(
        "firewall", "Firewall", "alerta",
        "Nenhum sinal de firewall (ufw/nftables/iptables/firewalld) detectado.",
        "Instale/ative um firewall (ex.: ufw) e libere só o necessário.")


def _check_atualizacoes(raiz: Path) -> list[dict]:
    verificacoes = []
    aviso = raiz / "var/lib/update-notifier/updates-available"
    try:
        texto = aviso.read_text(encoding="utf-8", errors="replace").strip()
        verificacoes.append(_verificacao(
            "atualizacoes", "Atualizações pendentes",
            "alerta" if texto else "ok",
            texto.splitlines()[0] if texto else "Nenhuma atualização indicada.",
            "Atualize pelo gerenciador de pacotes da distro (sem pressa de "
            "reiniciar serviços críticos sem planejar)." if texto else ""))
    except OSError:
        verificacoes.append(_verificacao(
            "atualizacoes", "Atualizações pendentes", "nao_verificado",
            "Sem indicador local detectável sem rede "
            "(var/lib/update-notifier/updates-available ausente). "
            "Verifique manualmente no gerenciador de pacotes."))
    if (raiz / "var/run/reboot-required").exists():
        verificacoes.append(_verificacao(
            "reboot", "Reinicialização pendente", "alerta",
            "var/run/reboot-required existe: alguma atualização pede reboot.",
            "Reinicie quando for seguro para aplicar correções de kernel."))
    return verificacoes


def _check_portas(raiz: Path) -> dict:
    portas: list[dict] = []
    leu = False
    for nome, ipv6 in [("proc/net/tcp", False), ("proc/net/tcp6", True)]:
        try:
            portas += analisar_proc_net_tcp(
                (raiz / nome).read_text(encoding="utf-8", errors="replace"),
                ipv6=ipv6)
            leu = True
        except OSError:
            continue
    if not leu:
        return _verificacao("portas", "Portas TCP em escuta", "nao_verificado",
                            "/proc/net/tcp inacessível neste ambiente.")
    unicas = {(p["ip"], p["porta"]) for p in portas}
    expostas = sorted(
        (porta, ip) for ip, porta in unicas
        if porta in PORTAS_SENSIVEIS and ip not in ("127.0.0.1", "::1"))
    lista = ", ".join(f"{ip}:{porta}" for ip, porta in
                      sorted(unicas, key=lambda x: x[1])[:20]) or "nenhuma"
    if expostas:
        detalhe = ("Portas sensíveis fora do localhost: " + ", ".join(
            f"{PORTAS_SENSIVEIS[p]} ({ip}:{p})" for p, ip in expostas)
            + f". Todas em escuta: {lista}.")
        return _verificacao(
            "portas", "Portas TCP em escuta", "alerta", detalhe,
            "Banco de dados/cache não deve escutar na rede sem necessidade: "
            "faça bind em 127.0.0.1 ou restrinja no firewall.")
    return _verificacao("portas", "Portas TCP em escuta", "info",
                        f"Em escuta: {lista}.")


def _check_aslr(raiz: Path) -> dict:
    try:
        valor = (raiz / "proc/sys/kernel/randomize_va_space").read_text(
            encoding="utf-8").strip()
    except OSError:
        return _verificacao("aslr", "ASLR (randomize_va_space)",
                            "nao_verificado", "Valor não legível aqui.")
    return _verificacao(
        "aslr", "ASLR (randomize_va_space)",
        "ok" if valor == "2" else "alerta",
        f"randomize_va_space = {valor} (esperado 2 = completo).",
        "Mantenha kernel.randomize_va_space=2." if valor != "2" else "")


def auditar(raiz: str | Path = "/", sshd_config: str | None = None) -> dict:
    """Roda todas as verificações somente leitura sob a raiz informada."""
    raiz = Path(raiz)
    verificacoes = []
    verificacoes.append(_verificacao(
        "sistema", "Sistema", "info",
        f"{platform.system()} {platform.release()} "
        f"({platform.machine()}), raiz auditada: {raiz}"))
    verificacoes += _check_permissoes(raiz)
    verificacoes += _check_contas(raiz)
    verificacoes += _check_ssh(raiz, sshd_config)
    verificacoes.append(_check_firewall(raiz))
    verificacoes += _check_atualizacoes(raiz)
    verificacoes.append(_check_portas(raiz))
    verificacoes.append(_check_aslr(raiz))
    score, faixa = pontuar(verificacoes)
    return {"simulado": False, "score": score, "faixa": faixa,
            "verificacoes": verificacoes}


def dados_simulados() -> dict:
    """Sistema fictício para estudar em qualquer SO (nenhum arquivo lido)."""
    verificacoes = [
        _verificacao("sistema", "Sistema", "info",
                     "Linux fictício (simulação), raiz auditada: /"),
        _verificacao("passwd", "Permissões de /etc/passwd", "ok",
                     "modo 0o644 (esperado 0o644)."),
        _verificacao("shadow", "Permissões de /etc/shadow", "ok",
                     "modo 0o640 (esperado 0o640 ou mais restrito); "
                     "conteúdo não lido."),
        _verificacao("uid_zero", "Usuários com UID 0 (poder de root)", "ok",
                     "UID 0: root."),
        _verificacao("sem_senha", "Contas sem senha (campo vazio no passwd)",
                     "ok", "Nenhuma conta com campo de senha vazio."),
        _verificacao("contas_login", "Contas humanas com shell de login",
                     "info", "1 conta(s) (UID >= 1000): alisson; "
                     "32 contas no total."),
        _verificacao("ssh_root", "SSH: login direto de root", "critico",
                     "PermitRootLogin yes — root pode logar direto por "
                     "senha/chave.",
                     "Defina PermitRootLogin no e use usuário comum + sudo."),
        _verificacao("ssh_senha", "SSH: login por senha", "alerta",
                     "PasswordAuthentication yes — login por senha ativo "
                     "(alvo de força bruta).",
                     "Prefira chaves SSH e defina PasswordAuthentication no."),
        _verificacao("firewall", "Firewall", "info",
                     "Sinais encontrados: ufw habilitado (etc/ufw/ufw.conf)."),
        _verificacao("atualizacoes", "Atualizações pendentes", "alerta",
                     "12 atualizações podem ser aplicadas imediatamente.",
                     "Atualize pelo gerenciador de pacotes da distro."),
        _verificacao("portas", "Portas TCP em escuta", "alerta",
                     "Portas sensíveis fora do localhost: MySQL "
                     "(0.0.0.0:3306). Todas em escuta: 0.0.0.0:22, "
                     "0.0.0.0:3306, 127.0.0.1:631.",
                     "Banco de dados não deve escutar na rede sem "
                     "necessidade: bind em 127.0.0.1 ou firewall."),
        _verificacao("aslr", "ASLR (randomize_va_space)", "ok",
                     "randomize_va_space = 2 (esperado 2 = completo)."),
    ]
    score, faixa = pontuar(verificacoes)
    return {"simulado": True, "score": score, "faixa": faixa,
            "verificacoes": verificacoes}


ROTULOS = {"ok": "OK", "alerta": "ALERTA", "critico": "CRÍTICO",
           "info": "INFO", "nao_verificado": "NÃO VERIFICADO"}


def formatar(resultado: dict, formato: str) -> str:
    if formato == "json":
        return json.dumps(resultado, ensure_ascii=False, indent=2)
    linhas = []
    if resultado["simulado"]:
        linhas.append("[SIMULAÇÃO — dados fictícios, nenhum arquivo do "
                      "sistema foi lido]")
    linhas.append(f"Score de segurança: {resultado['score']}/100 "
                  f"({resultado['faixa']})")
    linhas.append("")
    for v in resultado["verificacoes"]:
        linhas.append(f"[{ROTULOS[v['status']]}] {v['titulo']}: {v['detalhe']}")
        if v["recomendacao"]:
            linhas.append(f"    Recomendação: {v['recomendacao']}")
    linhas += ["", "Nada foi modificado. " + AVISO_ETICO]
    return "\n".join(linhas)


def criar_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seguranca-do-linux",
        description=(
            "Auditoria somente leitura de endurecimento do seu Linux: "
            "permissões, contas, SSH, firewall, atualizações, portas e "
            "ASLR, com score e recomendações."),
        epilog=AVISO_ETICO + " Para estudar em qualquer SO, use --simular.",
    )
    parser.add_argument("--simular", action="store_true",
                        help="usa dados fictícios (não lê o sistema), para "
                             "estudar/testar em qualquer sistema operacional")
    parser.add_argument("--raiz", default="/", metavar="PASTA",
                        help="raiz do sistema a auditar (padrão: /; útil "
                             "para auditar um disco montado ou testes)")
    parser.add_argument("--sshd-config", metavar="ARQUIVO",
                        help="arquivo sshd_config a analisar (padrão: "
                             "<raiz>/etc/ssh/sshd_config)")
    parser.add_argument("--formato", choices=["texto", "json"], default="texto",
                        help="formato da saída (padrão: texto)")
    parser.add_argument("--saida", metavar="ARQUIVO",
                        help="salva o relatório neste arquivo também")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = criar_parser().parse_args(argv)
    try:
        if args.simular:
            resultado = dados_simulados()
        else:
            raiz = Path(args.raiz)
            if not raiz.is_dir():
                raise ValueError(f"raiz não encontrada ou não é pasta: {raiz}")
            if str(raiz) == "/" and not sys.platform.startswith("linux"):
                raise ValueError(
                    "este sistema não é Linux; use --simular para estudar "
                    "com dados fictícios ou --raiz para um sistema montado.")
            if args.sshd_config and not Path(args.sshd_config).is_file():
                raise ValueError(
                    f"sshd_config não encontrado: {args.sshd_config}")
            resultado = auditar(raiz, args.sshd_config)
    except (ValueError, OSError) as erro:
        print(f"Erro: {erro}", file=sys.stderr)
        print(AVISO_ETICO, file=sys.stderr)
        return 2
    texto = formatar(resultado, args.formato)
    print(texto)
    if args.saida:
        try:
            Path(args.saida).write_text(texto + "\n", encoding="utf-8")
        except OSError as erro:
            print(f"Erro ao salvar em {args.saida}: {erro}", file=sys.stderr)
            return 2
        print(f"Relatório salvo em {args.saida}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
