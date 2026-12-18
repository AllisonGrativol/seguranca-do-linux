# Segurança do Linux

![Segurança do Linux](assets/banner.svg)

<p align="center"><img src="assets/logo.svg" alt="Logotipo Segurança do Linux" width="120"></p>

Checklists e auditoria somente leitura para endurecimento de sistemas Linux.

> **Status:** MVP funcional testado em 2026-12-17 — CLI em Python (só biblioteca padrão), 9 testes automatizados passando e modo `--simular` com dados fictícios para estudar em qualquer sistema operacional.

## ⚠️ Uso ético e autorizado (leia antes)

Esta é uma ferramenta **educacional e defensiva**, de auditoria **somente leitura** do **seu próprio** Linux (ou de sistema com **autorização expressa e documentada**). Ela **nunca modifica nada**, **nunca pede sudo**, não acessa a rede, não coleta senhas e **nunca lê o conteúdo de `/etc/shadow`** (só as permissões do arquivo). As recomendações são para você aplicar manualmente, entendendo cada uma. Para estudar sem tocar no sistema, use `--simular`.

## O que ela faz

Verifica e pontua (score 0–100; crítico −20, alerta −8), com recomendação por item:

- **Permissões** de `/etc/passwd`, `/etc/shadow` e `/etc/sudoers` (somente `stat`, sem ler shadow/sudoers).
- **Contas**: usuários extras com UID 0 (backdoor clássico), contas sem senha detectáveis no `/etc/passwd` e contas humanas com shell de login.
- **SSH** (de `/etc/ssh/sshd_config` ou `--sshd-config ARQUIVO`): `PermitRootLogin`, `PasswordAuthentication` e porta.
- **Firewall**: sinais de ufw/nftables/iptables/firewalld (arquivos e presença de comandos, sem executar nada com privilégio).
- **Atualizações pendentes** apenas se detectáveis localmente sem rede, e reinicialização pendente.
- **Portas TCP em escuta** via `/proc/net/tcp` e `tcp6`, destacando serviços sensíveis (banco de dados, Telnet etc.) fora do localhost.
- **ASLR** (`kernel.randomize_va_space`).
- Saída em **texto** ou **JSON** (`--formato`), salvável com `--saida`; `--raiz PASTA` audita um sistema montado em outra pasta.

## Instalação

Requer apenas **Python 3.10+** — nenhuma dependência externa, nada para instalar com pip.

```bash
git clone https://github.com/AllisonGrativol/seguranca-do-linux.git
cd seguranca-do-linux
python3 src/main.py --help
```

## Uso

### 1. Simulação (dados fictícios, qualquer sistema operacional)

```bash
python3 src/main.py --simular
```

Saída real:

```text
[SIMULAÇÃO — dados fictícios, nenhum arquivo do sistema foi lido]
Score de segurança: 56/100 (frágil — corrija os alertas)

[INFO] Sistema: Linux fictício (simulação), raiz auditada: /
[OK] Permissões de /etc/passwd: modo 0o644 (esperado 0o644).
[OK] Permissões de /etc/shadow: modo 0o640 (esperado 0o640 ou mais restrito); conteúdo não lido.
[OK] Usuários com UID 0 (poder de root): UID 0: root.
[OK] Contas sem senha (campo vazio no passwd): Nenhuma conta com campo de senha vazio.
[INFO] Contas humanas com shell de login: 1 conta(s) (UID >= 1000): alisson; 32 contas no total.
[CRÍTICO] SSH: login direto de root: PermitRootLogin yes — root pode logar direto por senha/chave.
    Recomendação: Defina PermitRootLogin no e use usuário comum + sudo.
[ALERTA] SSH: login por senha: PasswordAuthentication yes — login por senha ativo (alvo de força bruta).
    Recomendação: Prefira chaves SSH e defina PasswordAuthentication no.
[INFO] Firewall: Sinais encontrados: ufw habilitado (etc/ufw/ufw.conf).
[ALERTA] Atualizações pendentes: 12 atualizações podem ser aplicadas imediatamente.
    Recomendação: Atualize pelo gerenciador de pacotes da distro.
[ALERTA] Portas TCP em escuta: Portas sensíveis fora do localhost: MySQL (0.0.0.0:3306). Todas em escuta: 0.0.0.0:22, 0.0.0.0:3306, 127.0.0.1:631.
    Recomendação: Banco de dados não deve escutar na rede sem necessidade: bind em 127.0.0.1 ou firewall.
[OK] ASLR (randomize_va_space): randomize_va_space = 2 (esperado 2 = completo).

Nada foi modificado. USO ÉTICO: auditoria educacional e defensiva, SOMENTE LEITURA, do seu próprio Linux (ou com autorização expressa). Nada é modificado, sudo nunca é pedido e o conteúdo de /etc/shadow nunca é lido.
```

### 2. Auditar o seu Linux (somente leitura, sem sudo)

```bash
python3 src/main.py
python3 src/main.py --formato json --saida relatorio.json
python3 src/main.py --sshd-config /caminho/para/sshd_config
python3 src/main.py --raiz /mnt/disco-montado
```

Itens que o seu usuário não pode ver aparecem como **NÃO VERIFICADO** — a ferramenta não pede sudo para enxergar mais.

## Testes

9 testes com `unittest` (biblioteca padrão), **sem rede e sem tocar no sistema real** — a auditoria roda sobre uma raiz fictícia montada em pasta temporária, incluindo a garantia de que o conteúdo do shadow não aparece no relatório:

```bash
python3 -m unittest discover -s tests -v
# Ran 9 tests ... OK
```

## Limites honestos

- É um checklist básico de hardening, não uma auditoria completa (nada de CIS Benchmark inteiro, kernel, pacotes vulneráveis ou análise de malware).
- Sem privilégio, algumas coisas não são verificáveis — e ela diz isso (`NÃO VERIFICADO`) em vez de chutar: por exemplo, senhas vazias dentro do shadow e se o firewall está realmente ativo (presença ≠ ativo).
- Atualizações pendentes só aparecem se houver indicador local; ela não consulta a rede nem o gerenciador de pacotes.
- Portas em escuta vêm de `/proc/net/tcp(6)`: só TCP, sem nome do processo dono.
- O score é uma régua educacional simples (crítico −20, alerta −8), não uma medida oficial de risco.
- Ela nunca corrige nada sozinha: aplicar as recomendações é manual e por sua conta.

## Estrutura

```text
.
├── assets/banner.svg
├── docs/architecture.md
├── src/main.py          # CLI completa (biblioteca padrão)
├── tests/test_main.py   # 9 testes, sem rede
├── PROMPT-MUSE.md
├── .gitignore
├── LICENSE
└── README.md
```

## Roadmap

- [x] Definir o menor caso de uso funcional
- [x] Implementar o núcleo com testes
- [x] Adicionar exemplo reproduzível de uso (modo `--simular`)
- [x] Revisar segurança, privacidade e limites (somente leitura, sem sudo)
- [ ] Mais verificações (permissões de home, serviços systemd habilitados)
- [ ] Comparar relatórios ao longo do tempo (JSON de antes/depois)
- [ ] Publicar a primeira versão utilizável

## PROMPT PARA COLOCAR NO MUSE

Copie o texto abaixo e cole no Muse para ele instalar, implementar, testar e deixar esta ferramenta funcionando no seu computador:

```text
Muse, instale e deixe funcionando neste computador a ferramenta Segurança do Linux.

Repositório: https://github.com/AllisonGrativol/seguranca-do-linux
O que ela é: Checklists e auditoria somente leitura para endurecimento de sistemas Linux.
Topics do projeto: linux, hardening, cybersecurity, bash, blue-team, educacao

Faça tudo, nesta ordem, sem pular etapa:

1. ANALISE O REPOSITÓRIO INTEIRO antes de programar: README.md, docs/architecture.md, descrição, topics e estrutura de pastas. Entenda qual é a ferramenta, para quem ela serve e qual é o menor funcionamento real e útil dela. Se algo estiver ambíguo, escolha a opção mais simples e segura e me diga o que escolheu.

2. IMPLEMENTE O CÓDIGO COMPLETO E FUNCIONAL dentro de src/, certinho e organizado: ponto de entrada claro (ex.: src/main.py ou CLI equivalente), código limpo e comentado em português onde ajudar, mensagens de erro claras, sem senha/token/dado pessoal no código, e requirements.txt ou pyproject.toml quando houver dependências (prefira biblioteca padrão e ferramentas gratuitas). Nada de código de mentira, função vazia ou "TODO" no caminho principal.

3. CRIE TESTES em tests/ cobrindo o caminho principal e os erros mais comuns, e RODE os testes até todos passarem. Se um teste falhar, corrija o código, não o teste só para passar.

4. INSTALE A FERRAMENTA NESTE COMPUTADOR: baixe/clone o repositório, instale as dependências, configure o que for preciso e deixe um comando ou atalho pronto para eu usar. Peça minha confirmação antes de instalar algo fora da pasta do projeto ou que peça permissão de administrador, e não apague meus arquivos.

5. DOCUMENTE INSTALAÇÃO E USO passo a passo no README, em português brasileiro simples, com exemplos reais de comando (entrada e saída esperada), para qualquer pessoa saber utilizar a ferramenta certinho sem precisar adivinhar nada. Atualize o README somente com o que foi realmente implementado e testado — nunca apresente como pronto algo que não funciona.

6. ORGANIZE AS IMAGENS: mantenha o banner em assets/banner.svg referenciado no topo do README e, quando fizer sentido, adicione diagrama ou imagem de exemplo em assets/ explicando o fluxo da ferramenta. Deixe a estrutura profissional: README, PROMPT-MUSE.md, docs/architecture.md, LICENSE, .gitignore, src/, tests/ e assets/.

SEGURANÇA E ÉTICA: esta é uma ferramenta educacional/defensiva. Ela só pode ser usada em sistemas próprios, laboratório local ou alvos com autorização expressa e escopo documentado. Não implemente função para invadir, danificar, roubar dados ou burlar proteção de terceiros; inclua esse aviso no README e, quando fizer sentido, uma confirmação de autorização antes de executar.

7. VERIFIQUE EXECUTANDO DE VERDADE: rode a ferramenta com um exemplo real, mostre a saída, rode os testes de novo e só considere pronto quando funcionar. No final, me entregue um resumo curto: o que a ferramenta faz, onde ficou instalada, o comando para usar, o que foi testado e passou, e como desinstalar se eu quiser.

Meta: sair de repositório só organizado para ferramenta nota 10 — funcionando, testada, documentada e bonita.

AUTONOMIA TOTAL (prompt único): este é um super prompt de ponta a ponta — eu mando uma vez só e você faz tudo lá dentro, sem eu precisar mandar vários comandos depois. Não pare no meio, não faça perguntas desnecessárias e decida sozinho todos os detalhes razoáveis (estrutura, nomes de arquivos, biblioteca gratuita, formato de saída). Só pare e me pergunte se houver bloqueio real de permissão/segurança ou uma decisão que só eu posso tomar. Se uma etapa falhar, tente outra forma segura antes de desistir, e continue até a ferramenta estar funcionando e testada.
```

## Licença

MIT. Consulte `LICENSE`.
