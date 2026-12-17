# Manual do Pente-fino Forense

Este documento descreve a ferramenta inteira: o que ela faz, como se usa e o
que sai de cada comando. As telas e saídas mostradas vêm de uma execução real,
feita num contêiner Ubuntu com os cenários do laboratório. O roteiro dessa
execução e os arquivos que ela gerou estão em
[exemplos/demonstracao](exemplos/demonstracao/); a seção
[Como as capturas foram feitas](#17-como-as-capturas-foram-feitas) explica como
repetir.

Os guias por assunto continuam valendo e são citados em cada seção. Este manual
é o ponto de entrada; eles têm o detalhe.

## Sumário

1. [O que é](#1-o-que-é)
2. [Como o trabalho flui](#2-como-o-trabalho-flui)
3. [Obter e conferir o executável](#3-obter-e-conferir-o-executável)
4. [Preparação antes do incidente](#4-preparação-antes-do-incidente)
5. [Coleta pelo assistente](#5-coleta-pelo-assistente)
6. [Coleta pela linha de comando](#6-coleta-pela-linha-de-comando)
7. [O pacote de evidência](#7-o-pacote-de-evidência)
8. [Integridade, assinatura e cadeia de custódia](#8-integridade-assinatura-e-cadeia-de-custódia)
9. [O relatório de triagem](#9-o-relatório-de-triagem)
10. [Relatório técnico em PDF e rascunho para a ANPD](#10-relatório-técnico-em-pdf-e-rascunho-para-a-anpd)
11. [Ajuste da análise](#11-ajuste-da-análise)
12. [Disco montado e amostras](#12-disco-montado-e-amostras)
13. [Várias máquinas](#13-várias-máquinas)
14. [A central](#14-a-central)
15. [Exportação e artefatos avulsos](#15-exportação-e-artefatos-avulsos)
16. [Limites](#16-limites)
17. [Como as capturas foram feitas](#17-como-as-capturas-foram-feitas)
18. [Referência dos comandos](#18-referência-dos-comandos)

---

## 1. O que é

O Pente-fino Forense é um executável único, para Windows e Linux, que faz a
primeira etapa da resposta a um incidente numa máquina:

1. **Coleta** os vestígios que ajudam a decidir se houve comprometimento
   (processos, conexões, sessões, contas, mecanismos de persistência, registros
   de eventos, arquivos em pastas temporárias e outros), começando pelo que se
   perde mais rápido.
2. **Sela** o resultado: SHA-256 de cada arquivo, manifesto, registro de cadeia
   de custódia, hash do pacote e, se a equipe quiser, assinatura digital e
   carimbo do tempo.
3. **Analisa** o pacote selado e gera um relatório em português com a
   conclusão, os achados por severidade, a técnica MITRE ATT&CK de cada um, o
   que significa e o que fazer.

Ele não precisa ser instalado. Roda a partir de um pendrive ou de uma pasta de
rede e não depende de Python, .NET ou outro programa na máquina investigada.

A coleta segue a ordem de volatilidade da RFC 3227 e os cuidados de preservação
da NIST SP 800-86 e da ISO/IEC 27037. A tabela de aderência está no
[README](../README.md#aderência-às-normas).

**Para quem é.** Equipes de segurança e de TI que precisam responder a um
alerta sem ter um perito forense disponível. O relatório foi escrito para ser
entendido por quem não é da área, e o pacote guarda o que um perito vai pedir
depois.

**O que não é.** Não é antivírus, EDR nem SIEM. Não fica residente na máquina,
não bloqueia nada e não substitui a imagem forense completa do disco. É uso
defensivo, em equipamentos sob responsabilidade da equipe ou com autorização
formal.

## 2. Como o trabalho flui

```text
  antes do incidente            durante                       depois
  ------------------            -------                       ------
  chaves da equipe              coletar (ou assistente)       verificar
  linha de base por máquina  →  pacote .zip selado         →  analisar de novo com IOC,
  hashes conhecidos             relatório de triagem          regras e exceções
  regras e exceções             amostras cifradas             consolidar várias máquinas
                                envio para a central          exportar para outras ferramentas
```

Nada do que está em "antes" é obrigatório. Uma coleta sem preparação nenhuma já
entrega o pacote selado e o relatório. A preparação reduz o ruído e dá valor
probatório maior ao pacote.

Os comandos, na ajuda da própria ferramenta:

![Ajuda da ferramenta](img/manual/terminal-ajuda.png)

## 3. Obter e conferir o executável

Os binários são publicados na página de releases do repositório, um por
sistema: `pentefino_windows_amd64.exe`, `pentefino_windows_arm64.exe`,
`pentefino_linux_amd64` e `pentefino_linux_arm64`. Junto vêm o `SHA256SUMS`, a
assinatura dele e o SBOM.

Antes de usar, confira o hash do arquivo baixado com o `SHA256SUMS` e a
assinatura do `SHA256SUMS` com a chave pública em
[chave_release_publica.pem](chave_release_publica.pem). O passo a passo, e como
reproduzir o build a partir do código, está em [RELEASE.md](RELEASE.md).

A release traz também pacotes `.deb` e `.rpm`, a imagem de contêiner da
central e os manifestos para winget, Scoop e Homebrew, todos cobertos pelo
mesmo `SHA256SUMS`. Servem para a estação da equipe e para o servidor da
central. Na máquina investigada continue usando o executável solto, a partir
de mídia da equipe: instalar um pacote altera o sistema que se quer preservar.

Para compilar:

```sh
go build -o pentefino ./cmd/pentefino     # só para o sistema atual
./build.sh v1.0.0                     # todos os sistemas, SBOM e SHA256SUMS em dist/
```

## 4. Preparação antes do incidente

### 4.1 Chaves da equipe

São dois pares, com funções diferentes:

| Par | Comando | Para que serve |
|---|---|---|
| Assinatura (Ed25519) | `pentefino chaves -saida <pasta>` | Provar que o pacote foi gerado pela equipe e não mudou depois |
| Cifragem (age) | `pentefino chaves -cifragem -saida <pasta>` | Fazer o pacote sair cifrado, de modo que só a equipe abra |

![Geração das chaves](img/manual/terminal-chaves.png)

A chave privada de cifragem nunca vai para a máquina investigada: o coletor usa
só a pública. A chave privada de assinatura pode ir com o coletor (`-chave`) ou
ficar com a equipe, que assina o pacote depois com `pentefino assinar`. Detalhes
em [ASSINATURA.md](ASSINATURA.md).

### 4.2 Linha de base

A linha de base é uma coleta feita com a máquina saudável. No incidente, o
relatório compara as duas e mostra o que mudou em contas, serviços, tarefas,
agendamentos, chaves SSH, portas em escuta, binários SUID e outras categorias.
O que já existia perde prioridade.

```sh
pentefino coletar -caso BASE-2027 -responsavel "Ana Souza" -perfil completo -saida coletas -analisar=false
```

Guarde o `.zip` gerado. Ele é passado depois em `-base`.

### 4.3 Hashes conhecidos

A partir de uma coleta limpa, o comando abaixo gera a lista dos arquivos que a
equipe conhece. Um achado que só aponta arquivos dessa lista desce um nível de
severidade. Ele continua no relatório.

![Lista de hashes conhecidos](img/manual/terminal-hashes.png)

### 4.4 Perfis de coleta

O perfil define o que é coletado. Há dois gerais e cinco por tipo de incidente:

| Perfil | Quando usar |
|---|---|
| `rapido` | Primeira resposta: decidir em minutos se a máquina precisa ser isolada |
| `completo` | Incidente confirmado ou equipamento crítico. Inclui hives do registro, `$MFT`, diário USN, arquivos bloqueados, histórico de navegadores e mais registros |
| `volateis` | Só o que se perde ao desligar: processos, conexões e sessões |
| `ransomware` | Máquina cifrada |
| `vazamento` | Suspeita de cópia ou envio de dados |
| `conta-comprometida` | Login estranho ou conta criada sem autorização |
| `servidor-web` | Site invadido |
| `conteineres` | Servidor de contêineres ou nó de Kubernetes |

Cada perfil por cenário registra no relatório as perguntas que a investigação
precisa responder:

![Perfis por cenário](img/manual/terminal-perfis.png)

`pentefino listar` mostra, por sistema e perfil, cada artefato que será coletado:

![Artefatos do perfil rápido no Linux](img/manual/terminal-listar.png)

A equipe pode criar perfis e acrescentar, trocar ou desligar artefatos sem
recompilar, com uma pasta de definições em YAML passada em `-definicoes`. Ver
[PERFIS.md](PERFIS.md) e [DEFINICOES.md](DEFINICOES.md). A lista completa de
artefatos por sistema está no [README](../README.md#o-que-é-coletado).

## 5. Coleta pelo assistente

Quem não usa terminal dá dois cliques no executável. O assistente explica o que
vai acontecer, pergunta o tipo de incidente, o nome de quem está coletando e a
identificação do caso, pede a permissão de administrador, coleta e abre o
relatório.

![Assistente de coleta](img/manual/terminal-assistente.png)

A resposta à pergunta "O que aconteceu?" escolhe o perfil. No Windows, o
assistente pede a elevação pelo UAC; no Linux, pede para ser executado com
`sudo`. O mesmo assistente pode ser chamado com `pentefino assistente`.

## 6. Coleta pela linha de comando

A forma mínima pede só o caso e o responsável:

```sh
# Windows, PowerShell como administrador
E:\pentefino_windows_amd64.exe coletar -caso INC-2027-001 -responsavel "Ana Souza" -saida E:\coletas

# Linux
sudo /media/usb/pentefino_linux_amd64 coletar -caso INC-2027-001 -responsavel "Ana Souza" -saida /media/usb/coletas
```

Grave a coleta em mídia externa ou em pasta de rede. Escrever no disco da
máquina investigada pode sobrescrever arquivos apagados que ainda seriam
recuperáveis.

A execução abaixo usa quase tudo de uma vez: perfil completo, comparação com a
linha de base, assinatura, regras da equipe e pacote de amostras.

```sh
pentefino coletar -caso INC-2027-001 -responsavel 'Ana Souza' \
  -obs 'Alerta do monitoramento: conexao de saida suspeita' \
  -perfil completo -saida coletas \
  -base coletas/srv-web01_BASE-2027_20261214T141410Z.zip \
  -chave chaves/assinatura/pentefino_chave_privada.pem \
  -regras docs/exemplos/regras \
  -amostras chaves/cifragem/pentefino_cifra_chave_publica.txt
```

![Coleta completa](img/manual/terminal-coleta.png)

O que a tela mostra, na ordem:

- a versão, o caso, o responsável, a máquina e o hash do próprio executável;
- cada artefato com o resultado, o tamanho e o SHA-256, na ordem de
  volatilidade;
- o resumo (quantos saíram bem, parciais, com falha, indisponíveis e
  ignorados);
- o pacote e o hash dele, que deve ser anotado fora da coleta;
- a assinatura;
- a conclusão da análise e os achados mais graves;
- o caminho do relatório, do PDF e do pacote de amostras.

Nesta execução três artefatos falharam porque o contêiner não tem systemd. A
falha fica registrada com o motivo e não interrompe a coleta.

### Opções principais de `coletar`

| Opção | O que faz |
|---|---|
| `-caso`, `-responsavel` | Obrigatórias. Vão para o manifesto e para a cadeia de custódia |
| `-saida` | Pasta de destino. O padrão é a pasta atual |
| `-perfil` | `rapido` (padrão), `completo` ou um perfil por cenário |
| `-obs` | Observação livre, registrada na custódia |
| `-base` | Coleta de linha de base para o relatório mostrar o que mudou |
| `-memoria` | Captura a RAM antes de tudo, com AVML ou WinPmem colocado ao lado do executável (`auto`). A análise lê a imagem, no Linux e no Windows (experimental; docs/ANALISE.md) |
| `-chave`, `-tsa` | Assina o pacote e pede carimbo do tempo RFC 3161 |
| `-cifrar` | O pacote sai como `.zip.age` e as cópias em claro são apagadas |
| `-enviar` | Manda o pacote para uma URL pré-assinada, para a central ou para uma pasta de rede |
| `-amostras` | Copia os arquivos apontados pelos achados altos e críticos para um pacote cifrado à parte |
| `-raiz`, `-so`, `-host` | Coleta de um disco montado em vez da máquina atual |
| `-regras`, `-excecoes`, `-hashes-bons`, `-ioc` | Ajustes da análise feita ao final |
| `-definicoes` | Artefatos e perfis da equipe |
| `-max-arquivo`, `-max-total`, `-timeout` | Limites de tamanho e de tempo |
| `-direto-no-zip` | Grava os artefatos direto no `.zip`, sem a pasta aberta ao lado. Use quando o destino é lento (pendrive, pasta de rede): a coleta escreve várias vezes menos |
| `-analisar=false` | Só coleta, sem relatório |
| `-silencioso` | Sem saída no console, para disparo por GPO, Intune ou agendador |

A lista completa sai de `pentefino coletar -h`.

## 7. O pacote de evidência

Cada coleta gera uma pasta, o `.zip` dela e os arquivos que acompanham o
pacote. A análise fica numa pasta separada, fora do pacote de evidência.

Com `-direto-no-zip` a pasta aberta não existe: só o `.zip` e os arquivos que
o acompanham. O conteúdo do pacote é o mesmo, e o `pentefino verificar` o
confere do mesmo jeito. O custo é que, se a máquina cair ou a coleta for
interrompida à força no meio, o `.zip` fica incompleto e não abre, enquanto a
pasta aberta guardaria o que já tinha sido copiado. O arquivo que uma
ferramenta do sistema grava por conta própria (as colmeias do registro, por
exemplo) passa um instante pelo destino antes de entrar no pacote.

![Arquivos gerados](img/manual/terminal-arquivos.png)

| Arquivo | Conteúdo |
|---|---|
| `manifesto.json` | Cada artefato: comando executado, horários, resultado e SHA-256 |
| `SHA256SUMS` | Os mesmos hashes no formato do `sha256sum` |
| `cadeia_de_custodia.txt` | Registro para imprimir e assinar nas transferências |
| `coleta.log` | Cada passo com horário UTC |
| `processos/`, `rede/`, `sessoes/`, `sistema/`, `contas/`, `persistencia/`, `logs/` | Saídas por categoria |
| `arquivos/` | Cópias de arquivos, preservando o caminho original |
| `<coleta>.zip.sha256` | Hash do pacote |
| `<coleta>.zip.sig`, `.tsr` | Assinatura e carimbo do tempo, quando pedidos |
| `<coleta>.zip.p7s` | Assinatura com certificado ICP-Brasil, quando pedida com `-certificado` |
| `<coleta>_amostras.zip.age` | Arquivos suspeitos, cifrados |
| `<coleta>_analise/` | Relatório, PDF, CSVs, JSON e rascunho da ANPD |

Cada artefato recebe um estado: `ok`, `parcial`, `falha`, `indisponivel` (a
ferramenta ou o arquivo não existe naquele sistema) ou `ignorado` (fora do
perfil, sem privilégio ou acima do limite). Saber o que não foi coletado, e por
quê, faz parte da documentação da evidência.

Exemplos reais desses arquivos:
[coleta.log](exemplos/demonstracao/saida/coleta.log),
[cadeia_de_custodia.txt](exemplos/demonstracao/saida/cadeia_de_custodia.txt),
[manifesto.json](exemplos/demonstracao/saida/manifesto.json) e
[SHA256SUMS](exemplos/demonstracao/saida/SHA256SUMS).

## 8. Integridade, assinatura e cadeia de custódia

Quem recebe o pacote confere com `pentefino verificar`. O comando recalcula todos
os hashes, confere o hash do pacote e, se houver, a assinatura e o carimbo do
tempo.

![Pacote íntegro](img/manual/terminal-verificar.png)

Para mostrar o caso contrário, a demonstração abriu o pacote, acrescentou uma
linha ao `passwd` coletado e pôs um arquivo a mais na pasta:

![Pacote adulterado](img/manual/terminal-verificar-adulterada.png)

A saída aponta o arquivo alterado e o arquivo que não consta do manifesto, e o
comando termina com código de saída 1.

Os hashes também podem ser conferidos sem a ferramenta, com
`sha256sum -c SHA256SUMS` dentro da pasta da coleta.

O hash do pacote aparece na tela ao fim da coleta para ser anotado num registro
externo: o formulário em papel, o chamado do incidente. É esse registro externo
que permite provar depois que o pacote é o mesmo.

## 9. O relatório de triagem

O `relatorio.html` abre em qualquer navegador, sem internet. O exemplo usado
aqui está em
[exemplos/demonstracao/saida/analise/relatorio.html](exemplos/demonstracao/saida/analise/relatorio.html).
Ele foi gerado com esta análise, que acrescenta à coleta uma lista de
indicadores, as exceções da equipe e os hashes conhecidos:

![Análise com todos os ajustes](img/manual/terminal-analisar.png)

### 9.1 Conclusão e nota de risco

![Cabeçalho e conclusão](img/manual/relatorio-1-conclusao.png)

O topo traz o caso, a máquina, o sistema, a data da coleta e o perfil. Logo
abaixo vêm a nota de risco, de 0 a 100, a conclusão em uma frase, o estado da
integridade e a conta que levou à nota. A nota serve para decidir qual máquina
olhar primeiro. Ela não é uma probabilidade.

### 9.2 O que aconteceu, em ordem

![História do incidente](img/manual/relatorio-2-historia.png)

Esta seção reorganiza os achados de severidade média ou maior pela data de cada
um e pela etapa do ataque (execução, permanência, ganho de privilégio e
outras). Ela fala em indícios e diz o que não consegue responder: nesta coleta,
por exemplo, não há indício de como o acesso começou. Ao final vêm duas listas
curtas, o que fazer agora e o que não fazer, e a contagem de achados por
severidade.

### 9.3 Achados

![Achados](img/manual/relatorio-3-achados.png)

Cada achado tem a severidade, o título, a técnica ATT&CK quando há, o que
significa, o que fazer e as evidências, com o arquivo do pacote de onde cada
linha saiu. Achados que vieram da comparação com a linha de base são marcados
como "novo desde a linha de base".

Acima da lista há uma busca, que procura em tudo o que o achado mostra
(inclusive nas evidências), e três filtros: técnica do ATT&CK, categoria e
origem da regra (regra do Pente-fino, Sigma, linha de base, IOC e YARA, regra
da equipe). Eles se somam aos botões de severidade do topo. Em achado que tem
data, o botão "ver o que aconteceu em volta, na linha do tempo" leva à linha
do tempo já filtrada nos 15 minutos antes e depois.

As severidades são crítica, alta, média, baixa e info. Os achados vêm de cinco
fontes: regras próprias da ferramenta para Windows e Linux, regras Sigma do
SigmaHQ sobre os registros de eventos, indicadores informados pela equipe,
regras YARA e regras da equipe em YAML.

### 9.4 O que mudou desde a linha de base

![Mudanças desde a linha de base](img/manual/relatorio-4-linha-de-base.png)

Com `-base`, o relatório lista item a item o que apareceu ou sumiu desde a
coleta da máquina saudável. A mesma tabela sai em
`mudancas_linha_de_base.csv`.

### 9.5 Sessões, contêineres e navegadores

![Sessões, contêineres e downloads](img/manual/relatorio-5-navegadores.png)

No Linux, a seção de sessões mostra logins, falhas de login, execuções
registradas pelo auditd e os contêineres (Docker, Podman e runtime do
Kubernetes), quando existem na coleta; num nó de Kubernetes, diz também
quantos eventos do log de auditoria do servidor da API foram examinados. No
perfil completo, o relatório lista os downloads e as visitas dos navegadores,
com URL, arquivo gravado e horário. No Windows, as seções equivalentes mostram
programas executados (Prefetch, BAM, UserAssist, Amcache), arquivos abertos
recentemente e o diário USN.

### 9.6 Linha do tempo

![Linha do tempo](img/manual/relatorio-6-linha-do-tempo.png)

Todos os eventos com data, de todas as fontes, numa única linha do tempo em
UTC, com histograma e filtro por texto e por fonte. Um clique numa barra do
histograma mostra só aquele período; com Shift, um clique em outra barra pega
o intervalo entre as duas, e "aproximar" redesenha o gráfico só com o período
escolhido. A linha do tempo inteira vai dentro do relatório (até 250 mil
eventos; um relatório com 100 mil ocupa uns 11 MB) e a tabela é desenhada em
blocos de 500 linhas, para o navegador não travar. O mesmo conteúdo sai em
`linha_do_tempo.csv`.

### 9.7 Dados da coleta

![Dados da coleta](img/manual/relatorio-7-dados-da-coleta.png)

O fim do relatório repete os dados que identificam a coleta: ferramenta, hash
do executável, responsável, privilégio e contagem de artefatos por estado.

### 9.8 Arquivos da análise

| Arquivo | Conteúdo |
|---|---|
| `relatorio.html` | O relatório descrito acima |
| `relatorio_tecnico.pdf` | Relatório técnico para anexar a laudo ou chamado |
| `achados.json` | Achados, aceitos, nota de risco e história, para uso por outros programas |
| `linha_do_tempo.csv` | Linha do tempo |
| `mudancas_linha_de_base.csv` | Com `-base` |
| `navegacao.csv` | Visitas e downloads, no perfil completo |
| `execucoes.csv`, `arquivos_recentes.csv`, `usn.csv` | Windows |
| `sessoes.csv`, `auditd_execucoes.csv` | Linux |
| `memoria_processos.csv`, `memoria_modulos.csv`, `memoria_soquetes.csv`, `memoria_regioes.csv` e a pasta `memoria_regioes` | Só quando a coleta foi feita com `-memoria` e a imagem pôde ser lida (experimental) |
| `comunicado_anpd_rascunho.html` e `.md` | Rascunho do comunicado |
| `parecer.md`, `parecer_enviado.txt`, `parecer_apelidos.json` | Só depois de `pentefino explicar` (seção 10.1) |

O funcionamento da análise, regra a regra, está em [ANALISE.md](ANALISE.md).

## 10. Relatório técnico em PDF e rascunho para a ANPD

O `relatorio_tecnico.pdf` é organizado pelas fases da NIST SP 800-86: coleta,
exame, análise e relato. Traz em anexo o SHA-256 de cada artefato. É o
documento para anexar a um laudo, a um chamado ou ao registro do incidente.

| Primeira página | Página de achados |
|---|---|
| ![PDF, página 1](img/manual/pdf-pagina-1.png) | ![PDF, página 3](img/manual/pdf-pagina-3.png) |

O arquivo de exemplo está em
[exemplos/demonstracao/saida/analise/relatorio_tecnico.pdf](exemplos/demonstracao/saida/analise/relatorio_tecnico.pdf).

O rascunho do comunicado à ANPD segue os campos da Resolução CD/ANPD nº
15/2024. A ferramenta preenche o que sabe (fatos técnicos, datas, sistemas
afetados, medidas tomadas) e deixa marcado o que só a organização pode
informar, como a natureza dos dados pessoais e o número de titulares. É um
rascunho: a decisão de comunicar e o texto final são do encarregado.

![Rascunho do comunicado à ANPD](img/manual/anpd-rascunho.png)

### 10.1 Explicação por modelo de linguagem (opcional)

`pentefino explicar <pasta da análise>` pede a um modelo de linguagem um texto
em linguagem comum sobre os achados e grava `parecer.md`, marcado como texto
gerado. Por padrão usa um Ollama na própria máquina, e nada sai dela. O modelo
recebe só um resumo, com máquinas, usuários, endereços e caminhos trocados por
apelidos; o texto enviado fica em `parecer_enviado.txt`, e `-so-mostrar` para
antes de enviar. Com `-externo` o destino é a API da Anthropic, depois de um
aviso e de uma confirmação. O comando nunca roda na coleta. O que a troca pega,
o que não pega e os demais limites estão em [EXPLICAR.md](EXPLICAR.md); um
exemplo real está em
[exemplos/demonstracao/saida/analise/parecer.md](exemplos/demonstracao/saida/analise/parecer.md).

### 10.2 Contenção depois da coleta

Com o pacote selado, `pentefino conter -pacote <pacote>` segura o incidente na
própria máquina sem destruir nada: `-isolar -manter <endereço da equipe>` tira
a máquina da rede deixando a equipe alcançá-la, `-bloquear-conta` trava uma
conta local e `-suspender` para um processo sem encerrá-lo. O comando confere
o pacote antes (recusa pacote alterado ou de outra máquina), mostra o que vai
fazer e como desfazer, pede confirmação e grava cada medida em
`<pacote>_contencao.jsonl`, ao lado do pacote. `-desfazer` devolve o estado de
antes; `-estado` lista o que está ativo. Não corta o acesso de quem está
operando. Regras, registro e limites em [CONTER.md](CONTER.md).

![Conta bloqueada depois da coleta selada](img/manual/terminal-conter.png)

![Medida desfeita e registro assinado conferido](img/manual/terminal-conter-desfazer.png)

O registro desse exemplo está em
[exemplos/demonstracao/saida/contencao.jsonl](exemplos/demonstracao/saida/contencao.jsonl).

## 11. Ajuste da análise

A análise pode ser refeita quantas vezes for preciso sobre o mesmo pacote, com
`pentefino analisar`. Ela lê sempre o pacote selado, nunca a máquina.

### 11.1 Indicadores e YARA

`-ioc <arquivo>` recebe hashes, IPs e domínios, um por linha, com comentário
depois de `#`. A notação `1.2.3[.]4` é aceita. Um indicador encontrado vira
achado crítico. `-yara <regras>` roda um YARA instalado na estação da equipe
sobre os arquivos do pacote.

### 11.2 Regras Sigma

As regras do SigmaHQ vêm embutidas e são aplicadas aos registros de eventos do
Windows. `-sigma <pasta>` acrescenta as regras da equipe e `-sem-sigma` desliga
todas.

### 11.3 Regras da equipe

A equipe escreve detecções próprias em YAML sobre qualquer arquivo de texto,
CSV ou JSONL do pacote. Antes de usar, valida e testa contra uma coleta:

![Regras da equipe](img/manual/terminal-regras.png)

O formato está em [REGRAS.md](REGRAS.md) e há exemplos em
[exemplos/regras](exemplos/regras/).

### 11.4 Exceções

Uma exceção diz que determinado achado é legítimo naquele ambiente. Ela exige
a regra, uma condição, o motivo e o autor, e pode ter validade. O achado aceito
sai da lista principal e da nota de risco, mas continua no relatório, no PDF e
no JSON, numa seção própria, com o motivo. Indicadores de comprometimento e
arquivos com reputação maliciosa nunca são aceitos por exceção.

![Exceções](img/manual/terminal-excecoes.png)

### 11.5 Hashes conhecidos e reputação

`-hashes-bons` recebe a lista gerada na preparação
([4.3](#43-hashes-conhecidos)). `-reputacao virustotal` ou
`-reputacao malwarebazaar` consulta o hash dos arquivos apontados pelos achados
mais graves. Só o hash é enviado, nunca o arquivo, e só na análise, nunca na
coleta. A chave de acesso vai em variável de ambiente. A consulta revela ao
serviço que a equipe viu aquele arquivo, por isso vem desligada.

Exceções, hashes e reputação estão em [REPUTACAO.md](REPUTACAO.md). A consulta
real a esses dois serviços ainda não foi exercitada com uma chave de verdade:
os testes usam respostas simuladas.

## 12. Disco montado e amostras

### 12.1 Disco de máquina desligada

Com `-raiz`, a coleta é feita num disco montado em vez da máquina atual: o
disco de uma máquina desligada, uma imagem forense montada só para leitura ou
o disco de um Windows lido num Linux. Não há processos nem conexões nesse
caso, e o relatório avisa. Nenhum caminho sai da pasta indicada, mesmo que o
disco tenha links apontando para fora.

![Coleta de disco montado](img/manual/terminal-disco-montado.png)

Na demonstração, a raiz do próprio contêiner foi lida como se fosse o disco de
outra máquina (`-host srv-arquivos01`). A coleta de um disco real de máquina
desligada ainda precisa ser repetida em laboratório.

### 12.2 Amostras

Com `-amostras`, os arquivos apontados pelos achados altos e críticos são
copiados para um pacote à parte, sempre cifrado com a chave pública da equipe.
O pacote principal não muda. Para abrir, em ambiente isolado:

![Pacote de amostras](img/manual/terminal-amostras.png)

O `amostras.json` liga cada arquivo ao caminho original, ao hash e aos achados
que o apontaram. Ver [DISCO_E_AMOSTRAS.md](DISCO_E_AMOSTRAS.md).

## 13. Várias máquinas

### 13.1 Coleta remota

`pentefino remoto` coleta em várias máquinas em paralelo, por SSH no Linux e por
WinRM no Windows. Ele leva o binário, coleta, traz o pacote conferindo o hash
e apaga o que levou. Quem disparou fica registrado na cadeia de custódia.

```sh
pentefino remoto -caso INC-2027-001 -responsavel "Ana" -alvos maquinas.txt -usuario ana -sudo
```

Ver [REMOTO.md](REMOTO.md). Para disparar por Ansible, PsExec, GPO ou Intune,
ver [DISPARO.md](DISPARO.md). Este comando não entrou na demonstração porque
depende de outras máquinas; ele é exercitado na CI contra máquinas de
laboratório.

### 13.2 Consolidado

`pentefino consolidar` cruza as coletas de um incidente: máquinas por ordem de
risco, indicadores por máquina, itens raros (o que existe em uma só entre
máquinas parecidas) e em quais máquinas cada achado apareceu. Quando as
coletas registram logons de uma máquina na outra, o consolidado traz também o
mapa do incidente: o desenho de quem acessou quem, com qual conta, e a linha do
tempo de todas as máquinas numa lista só (detalhes em docs/REMOTO.md).

![Consolidar](img/manual/terminal-consolidar.png)

![Consolidado](img/manual/consolidado.png)

A raridade só é calculada com três máquinas ou mais do mesmo sistema; com
duas, o relatório avisa, como na tela acima.

### 13.3 Envio do pacote

Com `-enviar`, o pacote vai para uma URL pré-assinada (S3, MinIO, Azure Blob,
GCS), para a central ou para uma pasta de rede. O envio repete a tentativa
quando a rede cai, confere o que chegou e grava um recibo. A parte secreta da
URL não aparece em tela, log ou recibo. Ver [ENVIO.md](ENVIO.md).

## 14. A central

`pentefino central` é um processo que fica rodando na máquina da equipe e trata
cada pacote que chega, sem ninguém digitar comando. Os pacotes chegam por uma
pasta vigiada ou por HTTPS, com o mesmo envio que o coletor já faz.

```sh
pentefino central -pasta /srv/pentefino -escutar :8443 -tls-cert c.crt -tls-chave c.key \
  -token-arquivo tokens.txt -painel \
  -chave-publica assinatura.pem -chave-cifragem privada.txt \
  -avisar https://hooks.exemplo/...

# nos coletores
pentefino coletar ... -cifrar publica.txt -enviar 'https://central:8443/receber/{arquivo}?token=<token>'
```

Para cada pacote, a central confere o hash, decifra, confere o manifesto e a
assinatura, analisa, refaz o consolidado e o índice e avisa por webhook. O que
falha na conferência vai para a quarentena com o motivo.

Na demonstração, três pacotes foram enviados: dois assinados e um sem
assinatura, que a central recusou porque foi configurada para exigir a da
equipe.

![Envio para a central](img/manual/terminal-central-envio.png)

O registro da central durante esses envios:

![Registro da central](img/manual/terminal-central-log.png)

As pastas que ela mantém, com o pacote recusado na quarentena e o motivo:

![Pastas da central](img/manual/terminal-central-pastas.png)

O índice, que o painel serve, com os casos e os pacotes:

![Índice da central](img/manual/central-indice.png)

Cada caso (os pacotes coletados com o mesmo `-caso`) tem a sua página: as
máquinas, o consolidado do caso quando há duas ou mais, e a condução pela
equipe. Estado, responsável e anotações são registrados pelos formulários,
com data e autor (o rótulo do token), num arquivo só de acréscimo
(`casos.jsonl`). Anotar não altera pacote nem relatório.

![Página de um caso](img/manual/central-caso.png)

O aviso enviado ao webhook. O campo `text` é o que Teams, Slack e Mattermost
mostram; os demais campos servem a quem for integrar. O aviso não leva
evidência.

![Aviso por webhook](img/manual/terminal-central-aviso.png)

Cuidados e limites, que estão detalhados em [CENTRAL.md](CENTRAL.md):

- sem TLS, a central só escuta na própria máquina, a não ser que fique atrás
  de um proxy (`-sem-tls`). A demonstração usou HTTP local por isso;
- há dois perfis de token: o comum envia pacotes, lê os relatórios e registra
  nos casos; o de rótulo `leitura:` só lê. Não há usuários nem acesso por caso;
- nada do que chega é executado, e o pacote de amostras nunca é decifrado;
- o webhook real de Teams ou Slack e a central atrás de proxy ainda não foram
  exercitados.

## 15. Exportação e artefatos avulsos

`pentefino exportar` leva a linha do tempo e os achados para outras ferramentas:

| Formato | Destino |
|---|---|
| `timesketch` | Timesketch (JSONL) |
| `ecs`, `ecs-bulk` | Elastic, OpenSearch e Wazuh, no esquema ECS 8.11 |
| `l2tcsv` | log2timeline |
| `bodyfile` | `mactime`, do Sleuth Kit |

![Exportação](img/manual/terminal-exportar.png)

A CI importa cada formato na ferramenta de destino. Ver
[EXPORTACAO.md](EXPORTACAO.md).

`pentefino interpretar` lê um artefato solto e escreve JSON, um objeto por
linha: `.evtx`, Prefetch, hives do registro, `$UsnJrnl:$J`, a `$MFT`, o `SRUDB.dat` (SRUM) e outros bancos ESE, atalhos, Jump
Lists, bancos SQLite de navegadores, wtmp/btmp e `audit.log`. Os leitores são
da própria ferramenta e são conferidos com ferramentas de referência (as de
Eric Zimmerman, python-evtx, Plaso), o que permite analisar a coleta de um
Windows numa estação Linux.

## 16. Limites

- A análise automática é heurística. Ela tem falsos positivos e falsos
  negativos e serve para priorizar a investigação, não para encerrá-la.
- A ferramenta roda sobre um sistema que pode estar comprometido. Um rootkit
  de kernel pode esconder processos e conexões de qualquer coletor em modo
  usuário. No Linux, processos e conexões são lidos direto do `/proc`, o que
  dispensa `ps` e `ss`, mas não resolve esse caso.
- A captura de RAM usa ferramenta externa (WinPmem ou AVML), que precisa estar
  ao lado do executável. A leitura da imagem na análise é experimental: só
  x86-64, no Linux com BTF e, no Windows, nas compilações do kernel que têm
  perfil de símbolos (as outras pedem `pentefino simbolos`). Quando a imagem
  não pode ser lida, o relatório diz "Memória RAM capturada, mas NÃO
  analisada", com o motivo; ela continua no pacote para outra ferramenta.
  Detalhes e limites em [ANALISE.md](ANALISE.md).
- Regras Sigma com agregação e as que dependem de telemetria não coletada não
  são aplicadas. Sem Sysmon, a maior parte das regras de processo depende do
  evento 4688 com linha de comando ativada.
- O auditd só registra execuções se houver regra de auditoria para `execve`.
- A coleta no Windows usa o Windows PowerShell 5.1, presente desde o Windows
  10 e o Server 2016.
- O executável não tem assinatura de código (Authenticode).

O Windows foi provado em máquinas virtuais com Windows 10, Windows 11 e
Server 2022. Itens ainda não provados fora do laboratório: roteiro completo em
máquina Windows real, de uso diário, duplo clique com UAC, disco real de máquina
desligada, consulta real de reputação, webhook real e central atrás de proxy.
O estado de cada entrega está em [PLANO.md](PLANO.md).

## 17. Como as capturas foram feitas

As telas deste manual não foram montadas à mão. O roteiro
[exemplos/demonstracao/rodar.sh](exemplos/demonstracao/rodar.sh) roda dentro
de um contêiner Ubuntu 24.04 descartável e executa, em sequência:

1. ajuda, versão, perfis, lista de artefatos e geração das chaves;
2. coleta da máquina limpa (linha de base) e lista de hashes conhecidos;
3. os cenários inofensivos do laboratório ([lab/linux/simular.sh](../lab/linux/simular.sh)),
   que imitam técnicas de ataque;
4. o assistente e a coleta completa do incidente;
5. verificação do pacote íntegro e de uma cópia adulterada;
6. regras, exceções e análise com indicadores;
7. exportação, amostras, disco montado e consolidado;
8. a central recebendo três pacotes por HTTP e avisando um servidor de teste.

A saída de cada comando é gravada em texto em
[exemplos/demonstracao/terminal](exemplos/demonstracao/terminal/), e os
produtos em [exemplos/demonstracao/saida](exemplos/demonstracao/saida/). As
imagens do terminal foram geradas a partir desses textos, com as linhas longas
cortadas e o meio das saídas extensas omitido (marcado com `[...]`). As imagens
dos relatórios são capturas do HTML e do PDF abertos num navegador.

Para repetir:

```sh
mkdir -p /tmp/demo/src/repo/docs /tmp/demo/out
CGO_ENABLED=0 go build -o /tmp/demo/src/pentefino ./cmd/pentefino
cp -r lab /tmp/demo/src/repo/ && cp -r docs/exemplos /tmp/demo/src/repo/docs/
cp docs/exemplos/demonstracao/rodar.sh /tmp/demo/src/
docker run --rm --hostname srv-web01 -v /tmp/demo/src:/src:ro -v /tmp/demo/out:/out \
  ubuntu:24.04 bash /src/rodar.sh
```

O que a demonstração não cobre: Windows (o contêiner é Linux), captura de
memória, coleta remota, carimbo do tempo, pacote cifrado enviado por TLS e
consulta de reputação. Três artefatos falham e vários ficam indisponíveis no
contêiner, que não tem systemd nem registros de autenticação; numa máquina
real a coleta traz mais. Os nomes, o caso e os endereços são fictícios
(`203.0.113.0/24` é faixa reservada para documentação).

## 18. Referência dos comandos

| Comando | O que faz |
|---|---|
| `pentefino assistente` | Conduz a coleta com perguntas simples. É o que abre com duplo clique |
| `pentefino coletar` | Coleta no equipamento atual ou num disco montado |
| `pentefino verificar [-chave-publica chave.pem] [-raizes pasta] <pasta, .zip ou PDF assinado>` | Confere hashes, assinatura, carimbo do tempo e assinatura com certificado digital |
| `pentefino analisar [-base] [-ioc] [-yara] [-sigma] [-regras] [-excecoes] [-hashes-bons] [-reputacao] <coleta>` | Gera relatório, PDF, linha do tempo e rascunho da ANPD |
| `pentefino remoto -caso <id> -responsavel <nome> [-alvos arquivo] [usuario@maquina ...]` | Coleta em várias máquinas por SSH ou WinRM |
| `pentefino consolidar [-ioc] [-regras] [-saida pasta] <pasta ou pacotes...>` | Cruza várias coletas |
| `pentefino conter -pacote <pacote> [-isolar -manter ip] [-bloquear-conta nome] [-suspender pid] [-desfazer] [-estado]` | Depois da coleta selada: contenção que pode ser desfeita, com registro |
| `pentefino explicar [-externo] [-so-mostrar] <pasta da análise>` | Opcional: explicação dos achados por modelo de linguagem, com nomes trocados por apelidos |
| `pentefino central -pasta <pasta> [-escutar ...]` | Recebe, confere, analisa, consolida e avisa |
| `pentefino exportar [-formato ...] [-saida pasta] <coleta>` | Timesketch, ECS, l2tcsv e bodyfile |
| `pentefino enviar [-tentativas N] <URL ou pasta> <pacote>` | Envia um pacote já coletado e grava o recibo |
| `pentefino decifrar -chave <privada> [-saida pasta] <pacote.zip.age>` | Abre um pacote cifrado e confere o hash |
| `pentefino chaves [-cifragem] -saida <pasta>` | Gera o par de assinatura ou o de cifragem |
| `pentefino assinar -chave chave.pem [-certificado titular.pfx] [-tsa padrao] <pacote.zip ou relatorio.pdf>` | Assina um pacote já coletado e pede carimbo do tempo; com `-certificado`, assina com certificado ICP-Brasil A1 (docs/ASSINATURA.md) |
| `pentefino regras -validar <pasta> [-testar <coleta>]` | Valida e testa regras da equipe |
| `pentefino excecoes -validar <arquivo> [-testar <coleta>]` | Valida e testa exceções |
| `pentefino hashes -de <coleta limpa> -saida <arquivo>` | Gera a lista de hashes conhecidos |
| `pentefino simbolos -saida <pasta> <coleta>` | Prepara os símbolos do kernel do Windows para a análise da imagem de memória (`analisar -simbolos <pasta>`); roda na máquina de análise |
| `pentefino interpretar [-tipo ...] [-sigma] <arquivo>...` | Lê artefatos avulsos e escreve JSON |
| `pentefino listar [-so] [-perfil] [-markdown]` | Lista os artefatos por sistema e perfil |
| `pentefino perfis [-markdown]` | Mostra os perfis por cenário |
| `pentefino definicoes -exportar <pasta>` ou `-validar <pasta>` | Exporta ou valida definições de artefatos |
| `pentefino versao` | Versão, sistema e arquitetura |

Cada comando aceita `-h` e mostra as próprias opções.

### Documentos por assunto

| Assunto | Documento |
|---|---|
| Da suspeita ao relatório em cinco minutos | [INICIO_RAPIDO.md](INICIO_RAPIDO.md) |
| O que fazer por tipo de incidente | [PLAYBOOKS.md](PLAYBOOKS.md) |
| Passo a passo para equipes sem analista forense | [GUIA_EQUIPES.md](GUIA_EQUIPES.md) |
| Como a análise funciona | [ANALISE.md](ANALISE.md) |
| Assinatura, carimbo do tempo e ICP-Brasil | [ASSINATURA.md](ASSINATURA.md) |
| Perfis e definições de artefatos | [PERFIS.md](PERFIS.md), [DEFINICOES.md](DEFINICOES.md) |
| Regras da equipe | [REGRAS.md](REGRAS.md) |
| Exceções, hashes conhecidos e reputação | [REPUTACAO.md](REPUTACAO.md) |
| Disco montado e amostras | [DISCO_E_AMOSTRAS.md](DISCO_E_AMOSTRAS.md) |
| Contenção depois da coleta | [CONTER.md](CONTER.md) |
| Coleta remota e disparo em massa | [REMOTO.md](REMOTO.md), [DISPARO.md](DISPARO.md) |
| Envio do pacote | [ENVIO.md](ENVIO.md) |
| Central | [CENTRAL.md](CENTRAL.md) |
| Exportação | [EXPORTACAO.md](EXPORTACAO.md) |
| Releases, pacotes de instalação e build reproduzível | [RELEASE.md](RELEASE.md) |
| Comparação medida com UAC, Velociraptor e CyLR | [COMPARATIVO.md](COMPARATIVO.md) |
| Arquitetura e decisões de projeto | [DESENHO.md](DESENHO.md) |
| Plano e estado das entregas | [PLANO.md](PLANO.md) |
