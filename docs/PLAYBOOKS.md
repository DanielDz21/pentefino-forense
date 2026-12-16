# Playbooks por cenário

Um roteiro curto para cada tipo de incidente: o que rodar, o que olhar no
relatório e o que decidir. Todos partem do mesmo princípio: **coletar antes de
mexer**. Os detalhes de cada perfil (artefatos e perguntas) estão em
[PERFIS.md](PERFIS.md); o passo a passo geral, em [GUIA_EQUIPES.md](GUIA_EQUIPES.md).

Nos comandos, troque o caso e o responsável. No Windows, rode num PowerShell
aberto como administrador; no Linux, com `sudo`. Grave sempre em mídia externa
ou pasta de rede (`-saida`).

| Situação | Perfil | Roteiro |
|---|---|---|
| Não sei o que é, preciso decidir se isolo | `rapido` | [Primeira resposta](#primeira-resposta) |
| Vão desligar ou isolar a máquina agora | `volateis` | [Antes de desligar](#antes-de-desligar) |
| Arquivos cifrados, nota de resgate | `ransomware` | [Ransomware](#ransomware) |
| Suspeita de cópia ou envio de dados | `vazamento` | [Vazamento de dados](#vazamento-de-dados) |
| Login estranho, conta criada sem autorização | `conta-comprometida` | [Conta comprometida](#conta-comprometida) |
| Site invadido ou desfigurado | `servidor-web` | [Servidor web invadido](#servidor-web-invadido) |
| Contêiner ou cluster Kubernetes comprometido | `conteineres` | Sem playbook próprio ainda: colete em cada nó suspeito e veja a seção "Contêineres e Kubernetes" de [ANALISE.md](ANALISE.md) |
| O mesmo alerta em várias máquinas | qualquer um, com `remoto` | [Várias máquinas](#várias-máquinas) |

## Primeira resposta

```sh
pentefino coletar -caso INC-2027-001 -responsavel "Ana Souza" -saida E:\coletas
```

1. Leia a conclusão na tela e a caixa no alto do `relatorio.html`.
2. **Comprometimento provável** ou achado crítico: tire a máquina da rede, sem
   desligar, e siga o roteiro do cenário que os achados indicarem.
3. **Nenhum indício relevante**, mas o alerta original é forte: repita com
   `-perfil completo`. O `rapido` não traz o registro do Windows, a `$MFT` nem
   o histórico de navegadores.
4. Tendo uma coleta antiga da mesma máquina em estado bom, acrescente
   `-base BASE.zip`: o relatório mostra só o que mudou.

## Antes de desligar

Quando a decisão de isolar ou desligar já foi tomada e sobra um minuto.

```sh
pentefino coletar -perfil volateis -caso INC-2027-001 -responsavel "Ana Souza" -saida E:\coletas
```

- Com suspeita de malware só em memória, capture a RAM **antes**: deixe o
  WinPmem ou o AVML ao lado do executável e acrescente `-memoria auto`.
- Olhe no relatório: processos rodando de pastas temporárias ou com o
  executável apagado, e conexões para endereços externos com o processo que
  as abriu.
- Depois de isolar, volte com o perfil do cenário para o restante.

## Ransomware

```sh
pentefino coletar -perfil ransomware -caso INC-2027-001 -responsavel "Ana Souza" -saida E:\coletas
```

**Antes:** isole a máquina da rede (o cifrador se espalha por compartilhamentos),
sem desligar. Não apague a nota de resgate nem os arquivos cifrados.

**O que olhar no relatório**

- *Por onde entrou:* força bruta seguida de login, logins por RDP ou SMB de
  endereços externos, horário do primeiro acesso.
- *O que cifrou:* evidências de execução (Prefetch, Amcache, BAM) perto do
  horário em que os arquivos mudaram; executáveis em pastas de usuário ou
  temporárias.
- *Rastros apagados:* cópias de sombra removidas, logs de eventos limpos,
  antivírus desligado.
- *Persistência:* serviços, tarefas agendadas e chaves de inicialização novas.
  Se ficarem, o ataque volta depois da restauração.
- *Movimento lateral:* sessões SMB e conexões para outras máquinas da rede.

**Decisões**

- Quais outras máquinas coletar: as que aparecem nas conexões e nos logins.
  Use o [roteiro de várias máquinas](#várias-máquinas) com o hash do cifrador
  e os endereços do atacante num arquivo de indicadores (`-ioc`).
- Restaurar só depois de saber a porta de entrada e de remover a persistência.
- Havendo dados pessoais nos arquivos cifrados ou sinal de cópia anterior à
  cifragem, entregue o `comunicado_anpd_rascunho.html` ao encarregado.

## Vazamento de dados

```sh
pentefino coletar -perfil vazamento -caso INC-2027-001 -responsavel "Ana Souza" -saida E:\coletas
```

**Antes:** este perfil lê o histórico de navegação e os arquivos abertos por
cada usuário. Confirme que a coleta está autorizada pela política da
organização e registre a autorização em `-obs`. Considere `-cifrar` para o
pacote não ficar em claro.

**O que olhar no relatório**

- *Arquivos e pastas abertos* por usuário e data (`arquivos_recentes.csv`).
- *Dispositivos USB* de armazenamento conectados, com a data.
- *Navegador* (`navegacao.csv`): webmail, armazenamento em nuvem, sites de
  compartilhamento, e a lista de downloads.
- *Programas executados:* compactadores (7-Zip, WinRAR), sincronizadores
  (rclone, MEGA) e clientes de transferência.
- *Conexões externas* ativas no momento da coleta.

**Decisões**

- O que pode ter saído, por qual caminho e em que período: é a base do
  comunicado à ANPD e aos titulares (prazo de 3 dias úteis a partir do
  conhecimento).
- Preservar o pacote assinado (`pentefino assinar`), porque o caso pode virar
  processo trabalhista, cível ou criminal.

## Conta comprometida

```sh
pentefino coletar -perfil conta-comprometida -caso INC-2027-001 -responsavel "Ana Souza" -saida E:\coletas
```

**Antes:** não troque a senha nem apague a conta antes de coletar; anote o
nome da conta e o horário do login estranho.

**O que olhar no relatório**

- *Logins da conta:* de onde vieram e quando (`sessoes.csv` no Linux; eventos
  4624 e 4625 no Windows).
- *Força bruta:* muitas falhas seguidas de um sucesso do mesmo endereço.
- *Contas criadas ou promovidas* a administradoras; conta com UID 0 no Linux.
- *O que a conta executou* depois de entrar.
- *Acessos que sobrevivem à troca de senha:* chaves SSH autorizadas, tarefas,
  serviços, contas novas.

**Decisões**

- Trocar a senha e encerrar as sessões **depois** da coleta, e remover os
  acessos deixados para trás.
- Procurar os mesmos endereços de origem nas outras máquinas
  ([várias máquinas](#várias-máquinas), com `-ioc`).

## Servidor web invadido

```sh
sudo pentefino coletar -perfil servidor-web -caso INC-2027-001 -responsavel "Ana Souza" -saida /media/usb/coletas
```

**Antes:** não restaure o site nem apague os arquivos estranhos. Se o site
precisa sair do ar, bloqueie o acesso no firewall em vez de desligar o servidor.

**O que olhar no relatório**

- *Scripts alterados* na pasta do site nos últimos 7 dias (webshell).
- *Processos filhos do servidor web:* um shell ou interpretador lançado pelo
  nginx, Apache, IIS ou PHP é comando do atacante.
- *Logs de acesso:* o endereço que chamou o script estranho e desde quando.
- *Escalada e persistência:* binários SUID novos, cron, serviços, chaves SSH,
  `ld.so.preload`.

**Decisões**

- Restaurar de uma cópia anterior à primeira alteração (a data sai do
  relatório) e corrigir a falha explorada antes de voltar ao ar.
- Trocar as credenciais que o site usa (banco de dados, APIs): o atacante leu
  os arquivos de configuração.

## Várias máquinas

```sh
pentefino remoto -caso INC-2027-001 -responsavel "Ana Souza" -perfil rapido -alvos maquinas.txt
pentefino consolidar -ioc iocs.txt -saida consolidado coletas/
```

1. O `remoto` leva o binário, coleta, traz os pacotes conferindo o hash e
   apaga o que levou ([REMOTO.md](REMOTO.md)). Para Ansible, PsExec, GPO ou
   Intune, veja [DISPARO.md](DISPARO.md).
2. O `consolidar` ordena as máquinas por risco, mostra o que só existe em uma
   delas e em quais cada indicador apareceu.
3. Comece pela primeira da lista e siga o roteiro do cenário nela.

## Em todos os casos, ao final

- Anote o SHA-256 do pacote no formulário de custódia (`cadeia_de_custodia.txt`).
- Assine o pacote (`pentefino assinar -chave ... -tsa padrao`) e guarde `.zip`,
  `.sha256`, `.sig` e `.tsr` em dois lugares.
- Anexe o `relatorio_tecnico.pdf` ao chamado ou ao laudo.
- Quer cruzar com outras fontes? [EXPORTACAO.md](EXPORTACAO.md) leva os eventos
  para o Timesketch e o Elastic.
