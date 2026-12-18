# Arquitetura — Segurança do Linux

## Visão geral

Checklists e auditoria somente leitura para endurecimento de sistemas Linux.
MVP funcional em um único arquivo `src/main.py`, somente biblioteca padrão
do Python 3.10+ (testado em 2026-12-17). Nunca modifica o sistema, nunca
pede sudo, não acessa a rede e nunca lê o conteúdo de `/etc/shadow`.

## Componentes

- **Entrada**: `argparse` em português; `--simular` (dados fictícios,
  qualquer SO), `--raiz PASTA` (auditar sistema montado/testes, padrão `/`),
  `--sshd-config ARQUIVO`, `--formato texto|json`, `--saida ARQUIVO`.
  Fora do Linux e sem `--simular`/`--raiz`, recusa com explicação.
- **Parsers puros** (testáveis sem tocar no sistema): `analisar_passwd()`
  (UID 0, senha vazia, contas de login), `analisar_sshd()` (diretivas
  globais, primeira ocorrência, para no bloco `Match`) e
  `analisar_proc_net_tcp()` (portas LISTEN de `/proc/net/tcp(6)`, com
  decodificação do IP little-endian).
- **Coleta somente leitura**: permissões via `stat` de `/etc/passwd`,
  `/etc/shadow` e `/etc/sudoers` (conteúdo de shadow/sudoers nunca aberto);
  contas do `/etc/passwd`; SSH do `sshd_config`; sinais de firewall
  (arquivos de configuração e presença de comandos via `shutil.which`, sem
  executar); atualizações pelo indicador local
  `var/lib/update-notifier/updates-available` e `var/run/reboot-required`
  (sem rede); portas de `/proc/net/tcp(6)`; ASLR de
  `proc/sys/kernel/randomize_va_space`. O que não dá para ver vira
  `nao_verificado`, nunca chute.
- **Score**: `pontuar()` parte de 100, desconta 20 por crítico e 8 por
  alerta, com faixa qualitativa. Régua educacional simples.
- **Saída**: `formatar()` gera texto legível ou JSON; `--saida` grava.

## Fluxo

```text
--simular OU raiz do sistema -> verificações somente leitura
  -> status por item (ok/alerta/crítico/info/não verificado)
  -> score + recomendações -> texto/JSON (+ arquivo opcional)
```

## Limites

Checklist básico, sem privilégio: presença de firewall não prova que está
ativo, senhas dentro do shadow não são verificáveis e atualizações só
aparecem com indicador local. Ver "Limites honestos" no README.

## Princípios

- Menor fluxo completo, testável sem rede e sem sistema real (`--simular`
  e raiz fictícia nos testes).
- Somente leitura e sem sudo: na dúvida, `NÃO VERIFICADO`.
- Nenhum dado sai da máquina; recomendações são aplicadas manualmente.
