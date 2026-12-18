# Um coletor de triagem forense do zero: o que aprendi construindo o Pente-fino Forense

*Daniel da Silva*

*Rascunho de 18/12/2026, para publicar depois da v1.0.0. Os números são das
medições registradas no repositório até esta data.*

## A primeira hora de um incidente

Um alerta dispara numa estação de trabalho às três da tarde. Antes de qualquer
investigação profunda, alguém precisa responder a uma pergunta simples: isto é
um incidente de verdade, e a máquina precisa ser isolada agora?

Para responder, o analista olha os processos em execução, as conexões abertas,
quem está logado, o que foi configurado para iniciar sozinho e o que os logs
registraram. Na maioria das equipes pequenas e médias que conheço, essa coleta
é feita à mão: comandos digitados de memória, em ordem aleatória, com a saída
colada num bloco de notas e nenhuma garantia de que aquilo não mudou depois. A
informação volátil se perde, o material colhido não serve como prova e cada
pessoa coleta de um jeito.

O Pente-fino Forense nasceu para automatizar essa primeira etapa. É um
executável único, para Windows e Linux, que coleta por ordem de volatilidade,
sela o que coletou e entrega um relatório em português dizendo o que é
suspeito, por quê e o que fazer. Começou como prova de conceito do meu Projeto
de Aplicação no MBA em Segurança da Informação e virou uma ferramenta que
pretendo manter e publicar com licença Apache 2.0.

Este artigo conta as decisões de desenho, como a ferramenta foi provada e, com
o mesmo peso, o que deu errado no caminho.

## Por que mais um coletor

Já existem coletores bons e gratuitos: KAPE, Velociraptor, CyLR e UAC. Eles
resolvem a coleta. O que eles não resolvem, de propósito, é transformar a
coleta em decisão. O resultado é um pacote de arquivos ou de tabelas que alguém
com experiência precisa abrir, sabendo o que procurar, ou levar para outra
ferramenta.

Três lacunas me pareceram relevantes para o contexto brasileiro:

1. **Quem coleta nem sempre sabe analisar.** Em muitas empresas o primeiro a
   chegar na máquina é o suporte, não um analista forense.
2. **A evidência precisa valer alguma coisa depois.** O Código de Processo
   Penal, nos artigos 158-A a 158-F, descreve a cadeia de custódia. A MP
   2.200-2/2001 dá valor jurídico à assinatura com certificado ICP-Brasil.
   Hashes soltos num arquivo de texto não chegam perto disso.
3. **A LGPD cobra prazo.** A Resolução CD/ANPD nº 15/2024 pede que o incidente
   com dados pessoais seja comunicado com fatos técnicos que, no calor do
   momento, ninguém tem organizados.

O Pente-fino tenta cobrir a coleta e essas três lacunas num binário só, sem
pretender substituir as ferramentas acima onde elas são melhores.

## Decisões de desenho

### Um binário, quase nenhuma dependência

A ferramenta é escrita em Go. O motivo principal não é desempenho: é poder
gerar, a partir do mesmo código, um executável estático para Windows e Linux
que roda de um pendrive sem instalar nada. Python e PowerShell 7 não estão
presentes por padrão nos sistemas investigados, e instalar um interpretador
numa máquina suspeita altera justamente o que se quer preservar (a ISO/IEC
27037 pede o mínimo de manuseio e alteração).

As dependências externas são cinco, todas com versão fixada e registradas no
NOTICE: `yaml.v3` para as definições, `age` para cifrar o pacote,
`go-pkcs12` para abrir o certificado A1 e `golang.org/x/crypto` e
`golang.org/x/sys`. Leitores de formatos forenses, cliente WinRM, leitor de
SQLite e gerador de PDF foram escritos do zero. Isso custou tempo, mas deixou
cada linha que interpreta evidência sob o mesmo regime de teste.

### Ordem de volatilidade e desconfiança do sistema

A coleta segue a RFC 3227: memória, rede, sistema, persistência, logs e, por
último, arquivos. Cada fase é um arquivo YAML embutido no binário (12 arquivos,
seis por sistema), que a equipe pode substituir com `-definicoes` sem
recompilar. Os arquivos usados entram no manifesto com hash, para que outro
examinador consiga repetir a coleta.

Como o sistema investigado pode estar comprometido, a ferramenta desconfia
dele. Comandos externos só rodam de diretórios confiáveis, com `PATH` fixo,
porque um atacante pode plantar um `ps` ou um `netstat` falso. No Linux,
processos e conexões são lidos direto do `/proc`. No Windows, os arquivos que o
sistema mantém travados (`NTUSER.DAT`, `UsrClass.dat`, Amcache) são lidos do
NTFS bruto, e a `$MFT`, o diário USN e o `$LogFile` são copiados direto do
disco por um leitor NTFS próprio.

### Selar antes de analisar

Cada arquivo tem o SHA-256 calculado no momento em que é gravado, não depois.
O pacote leva um manifesto, um `SHA256SUMS`, o registro de cadeia de custódia
(caso, responsável, equipamento, horários em UTC, hash do próprio executável) e
o zip com a sua soma. Opcionalmente, o pacote é assinado com Ed25519, recebe um
carimbo do tempo RFC 3161 de uma autoridade independente e pode ser assinado
com certificado ICP-Brasil A1, no perfil CAdES para o pacote e PAdES para o
relatório técnico em PDF. O comando `verificar` recalcula tudo e aponta
qualquer arquivo alterado, removido ou acrescentado.

A regra que mais guiou o desenho foi esta: **a análise lê sempre o pacote
selado, nunca a máquina viva.** Assim, o que o relatório afirma pode ser
refeito por qualquer pessoa a partir da mesma evidência.

### Nada de rede durante a coleta

A coleta não usa a rede, a não ser que o operador peça (carimbo do tempo,
envio do pacote). A consulta de reputação de hashes e a explicação opcional por
modelo de linguagem existem, mas só rodam na análise, por comando explícito, e
a explicação troca nomes de máquinas, usuários, endereços e caminhos por
apelidos antes de qualquer envio.

## Ler os artefatos sem depender de ninguém

Grande parte do trabalho foi escrever leitores de formatos binários: EVTX
(BinXML), Prefetch das versões 17 a 31 (inclusive o comprimido com LZXPRESS
Huffman do Windows 10 e 11), colmeias do registro com aplicação dos logs de
transação `.LOG1` e `.LOG2`, `$MFT`, diário USN, bancos ESE (para o SRUM),
SQLite com `-wal` (histórico de navegadores), atalhos e Jump Lists, wtmp e o
log do auditd. Sobre eles saem Shimcache, Amcache, UserAssist, BAM, serviços,
autoexecução, USB e uso de rede por programa.

Escrever leitor próprio só faz sentido se ele for tão confiável quanto a
referência. Por isso valem três regras para todo leitor:

- **Teste com arquivo real**, guardado no repositório com origem e licença.
- **Fuzzing**, e nenhum pânico com entrada malformada. Evidência vem de máquina
  comprometida e pode ter sido construída para derrubar quem a lê. Hoje são 31
  alvos de fuzzing.
- **Conferência com uma ferramenta de referência**: as de Eric Zimmerman
  (PECmd, AppCompatCacheParser, AmcacheParser, EvtxECmd, MFTECmd, LECmd,
  JLECmd), python-evtx, Plaso, dissect.esedb e Volatility 3. **Divergência é
  defeito**, não "diferença de interpretação".

A terceira regra já se pagou. Na conferência de 14/12, feita em máquinas
virtuais com Windows 10 e 11, as onze comparações bateram, mas só depois de
corrigido o leitor ESE: ele recusava o `SRUDB.dat` do Windows 11. Sem a
comparação, o SRUM simplesmente não apareceria no relatório dessas máquinas, e
ninguém notaria.

### Memória RAM sem pacote de símbolos

A parte mais ambiciosa, ainda marcada como experimental, é ler a imagem de
memória sem o Volatility. No Linux, a localização do kernel usa BTF e
kallsyms, que já estão na própria imagem, então não é preciso montar um perfil
para cada kernel. No Windows, o perfil é tirado do PDB do kernel, com 3
símbolos e 31 campos, e fica embutido no binário depois de conferido com uma
imagem real.

A leitura foi comparada com o que o próprio sistema informa e com o
Volatility 3. No Windows Server 2022, no Windows 10 22H2 e no Windows 11 24H2,
com 45, 73 e 128 processos, nenhum saiu diferente; módulos do kernel e regiões
de memória também bateram. No Linux, nos kernels 5.15, 6.8 e 7.0, processos,
hora de início, módulos, regiões, soquetes e YARA por processo saíram sem
diferença. Esse assunto merece um artigo próprio, que vem na sequência.

## Da coleta à decisão

A análise junta regras próprias para Windows e Linux (92 identificadores de
achado hoje), 2.080 regras Sigma do SigmaHQ embutidas, IOCs, YARA e regras que
a própria equipe escreve em YAML. Cada achado tem severidade, técnica MITRE
ATT&CK, uma explicação em linguagem simples e o que fazer.

Alguns recursos mudam a experiência de quem não é especialista:

- **Linha de base.** Uma coleta da máquina saudável, feita antes. No
  incidente, o relatório mostra só o que mudou. No laboratório, ela é a
  diferença entre apontar 6 e 10 dos 11 cenários do Linux.
- **Nota de risco** de 0 a 100, com a conta explicada, para decidir por qual
  máquina começar.
- **História do incidente**: os achados em ordem de data e por etapa do ataque,
  com o que a narrativa não consegue responder. A regra de redação é falar em
  indício, nunca em certeza.
- **Relatório técnico em PDF** pelas fases do NIST SP 800-86, com o hash de
  cada artefato em anexo, e **rascunho do comunicado à ANPD** preenchido com
  os fatos técnicos.
- **Alcance da cifragem**: num ransomware, o diário USN diz a extensão nova,
  quantos arquivos, em quais pastas, quando começou e quando parou.
- **Mapa do incidente** entre máquinas, a partir dos logons vindos de outro
  endereço. A seta prova o logon, não a invasão, e o relatório diz isso.

Em volta disso cresceram coleta remota por SSH e WinRM, pacote cifrado, envio
para armazenamento de terceiros, uma central que recebe e analisa os pacotes e
uma contenção guiada que só faz o que pode ser desfeito. Cada um tem
documentação própria no repositório.

## Provar que funciona

Uma ferramenta forense que não foi provada é uma opinião. A prova aqui tem
três camadas.

**Testes automatizados.** São cerca de 38 mil linhas de Go e 13 mil de teste,
com 241 funções de teste. A lista de artefatos coletados tem um arquivo de
referência: se ela mudar sem querer, o teste reprova.

**Laboratório de ataques simulados.** São 18 cenários no Windows e 14 no Linux,
cada um ligado a uma técnica do MITRE ATT&CK: persistência por chave Run,
tarefa agendada, serviço e assinatura WMI; PowerShell codificado; exclusão no
Defender; conta nova em Administradores; programa executado e apagado; datas
adulteradas; cifragem em massa com nota de resgate; webshell; chave SSH
plantada; binário SUID; cron que chama script suspeito; contêiner privilegiado
com a raiz montada; entre outros. Nada é malicioso de verdade: a "cifragem"
só renomeia arquivos de teste e a webshell só imprime um texto. Para cada
cenário existe um `simular` e um `limpar`.

O critério que mais importa é o da máquina limpa: **zero alerta alto na linha
de base**. Achado novo só entra com um cenário que o prove e sem disparar na
máquina limpa. Uma ferramenta que grita em toda máquina é desligada na segunda
semana.

**Máquinas virtuais locais.** No Windows, o laboratório roda em máquinas
virtuais criadas na própria máquina de desenvolvimento, sem rede: em 14/12 o
Windows 10 e o 11 passaram com a máquina limpa sem alerta alto e 15 dos 18
cenários. Os três que faltaram dependem de rede ou de uma segunda máquina.

## O comparativo medido

Comparar com as ferramentas estabelecidas era obrigatório, e o primeiro
cuidado foi não maquiar. Os cenários são os do laboratório do próprio
Pente-fino, que foi ajustado para encontrá-los; as outras ferramentas nunca os
viram. O Velociraptor foi usado sem servidor, que não é o uso para o qual foi
feito. O KAPE ficou de fora porque o download pede aceite de licença. Esses
limites estão no topo do documento do comparativo, antes dos números.

Com essas ressalvas, três rodadas por ferramenta, mediana:

| | Cenários coletados | Tempo | Pacote |
|---|---|---|---|
| **Linux** (contêiner Ubuntu 24.04, 11 cenários) | | | |
| Pente-fino, perfil completo | 11 | 0,26 s | 0,09 MB |
| UAC 3.5.0, perfil `full` | 10 | 52,14 s | 2,82 MB |
| Velociraptor 0.77.4 | 4 | 0,89 s | 0,05 MB |
| CyLR 2.2.0 | 4 | 0,69 s | 0,08 MB |
| **Windows** (Windows 10 22H2, 16 cenários) | | | |
| Pente-fino, perfil completo | 15 | 54,04 s | 51,66 MB |
| Pente-fino, completo direto no zip | 15 | 47,32 s | 51,95 MB |
| Velociraptor 0.77.4 | 15 | 32,36 s | 9,60 MB |
| CyLR 2.2.0 | 14 | 39,92 s | 60,52 MB |

No Windows, as três ferramentas ficaram a um cenário uma da outra, e o
Pente-fino foi o mais lento. No Linux, o UAC é o concorrente mais abrangente e
troca tempo por material: o pacote dele tem quase mil arquivos. O tempo do
Pente-fino no Linux é favorecido pelo contêiner, que não tem systemd nem
journal, e não vale para um servidor real.

A diferença está na linha seguinte: **coletar não é apontar.** Sem ninguém
procurar, o Pente-fino apontou como suspeitos 6 dos 11 cenários do Linux e 12
dos 16 do Windows; com linha de base, 10 e 13. As outras ferramentas, neste
uso, entregam material para alguém examinar. O que ficou sem apontar está
listado com o motivo: as falhas de login simuladas ficam abaixo do limite da
regra de força bruta, e abrir um documento não é suspeito por si só.

## O que deu errado

Esta é a parte que eu gostaria de ter lido antes de começar.

**Uma medição errada publicada.** A primeira versão do comparativo dizia que o
Pente-fino levava 408 s no Windows e atribuía a demora à leitura crua do
disco. A explicação parecia razoável e estava errada: o volume de saída da
máquina virtual estava ligado como USB 1.1, que grava perto de 1 MB por
segundo, e o tempo de cada ferramenta acompanhava o que ela gravava. Com USB 3
e a bateria refeita, foram 54 s. O documento corrigido conta o erro em vez de
apagá-lo. E o erro deixou um recurso: a opção `-direto-no-zip`, que grava só o
pacote final. Num destino lento de verdade, ela levou a coleta de 401 s para
216 s.

**Rastro coletado não é rastro encontrado.** Na primeira rodada do
comparativo, o PowerShell com comando codificado estava no pacote e nenhum
achado o citava. Faltava uma regra, que passou a ler a linha de comando no
evento 400 do log clássico do PowerShell. Sem o comparativo eu continuaria
achando que o cenário estava coberto.

**Uma falha sem explicação.** Numa das rodadas em destino lento, a coleta
travou. Não se repetiu em quinze coletas seguintes no mesmo volume, e o que a
rodada deixou não foi guardado. A causa continua desconhecida, e o documento
diz isso.

**A CI parou.** Desde 11/12 o GitHub Actions recusa os jobs por limite de
gastos da conta. Os workflows que comparavam os leitores com as ferramentas de
referência, capturavam memória real e importavam a exportação num Timesketch
deixaram de rodar. A resposta foi levar a prova para máquinas virtuais e
contêineres locais e fazer cada PR dizer o que não foi provado. É mais
trabalhoso e mais honesto do que deixar um selo verde antigo no README.

## Limites atuais

- A leitura de memória é experimental e só foi conferida em máquinas virtuais
  (no Windows, sem VBS).
- macOS não é suportado.
- O comparativo não tem o KAPE, só usou Windows 10 e Ubuntu 24.04, e os
  cenários favorecem o Pente-fino.
- A assinatura ICP-Brasil foi aceita pelo `openssl cms -verify`, pelo `pdfsig`
  e pelo `qpdf` com uma cadeia de teste; falta assinar com um e-CPF real e
  validar no verificador do ITI.
- Podman, CRI-O, k3s e clusters gerenciados não têm laboratório.

## Próximos passos

A v1.0.0 está prevista para fevereiro de 2027, quando o repositório deve abrir
junto com o site de documentação, os pacotes de instalação (`.deb`, `.rpm`,
winget, Scoop, Homebrew e imagem da central), o build reproduzível e o
`SHA256SUMS` assinado. Dois artigos seguem este: um sobre a leitura de memória
sem pacote de símbolos e outro sobre assinatura ICP-Brasil em evidência
digital.

Se você trabalha com resposta a incidentes numa equipe pequena, o que mais me
interessa é saber onde a ferramenta falha na sua realidade: o cenário que ela
não aponta, o achado que dispara sem motivo, o passo do guia que não ficou
claro.

*Ferramenta defensiva, para uso em equipamentos sob responsabilidade de quem
coleta ou com autorização formal.*
