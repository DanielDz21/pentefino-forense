<div align="center">

# Pente-fino Forense

**Coletor de triagem forense automatizada para endpoints Windows e Linux**

O nome vem de *passar o pente-fino*: examinar tudo, nos mínimos detalhes, até achar o que está escondido. É o que a ferramenta faz numa máquina suspeita.

Um único executável que, em minutos, coleta as evidências de um incidente na ordem certa, com hash e cadeia de custódia,<br>
e entrega um <b>relatório de triagem em português</b> que diz o que é suspeito, por quê e o que fazer.

![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)
![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011%20%7C%20Server%202016%2B-0078D6?logo=windows&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-Debian%20%7C%20Ubuntu%20%7C%20RHEL-FCC624?logo=linux&logoColor=black)
![Dependências](https://img.shields.io/badge/depend%C3%AAncias%20diretas-5-success)
![Licença](https://img.shields.io/badge/licen%C3%A7a-Apache%202.0-blue)
[![CI](https://github.com/DanielDz21/pentefino-forense/actions/workflows/ci.yml/badge.svg)](https://github.com/DanielDz21/pentefino-forense/actions/workflows/ci.yml)
![Versão](https://img.shields.io/badge/vers%C3%A3o-1.0.0-blue)
![Status](https://img.shields.io/badge/status-prova%20de%20conceito-orange)


https://github.com/user-attachments/assets/86cd0279-5923-4fc0-b940-6ba83ff98208


**Português** • [English](README.en.md) • [Manual completo](docs/MANUAL.md) • [Início rápido em 5 minutos](docs/INICIO_RAPIDO.md) • [Playbooks por cenário](docs/PLAYBOOKS.md)

[O problema](#o-problema) •
[Diferenciais](#o-que-o-torna-diferente) •
[Recursos](#recursos) •
[Início rápido](#início-rápido) •
[O que é coletado](#o-que-é-coletado) •
[Integridade](#integridade-e-cadeia-de-custódia) •
[Arquitetura](#arquitetura) •
[Normas](#aderência-às-normas) •
[Laboratório](#laboratório-de-validação) •
[Limitações](#limitações-conhecidas)

</div>

---

## O problema

Quando um alerta dispara em uma estação ou servidor, a primeira pergunta é: **isto é um incidente real e preciso isolar a máquina agora?** Para responder, o analista precisa ver quais processos estão rodando, para onde a máquina está se conectando, quem está logado, o que foi configurado para iniciar sozinho e o que os logs mostram.

Sem um procedimento padronizado, essa coleta costuma ser manual e incompleta: comandos digitados de memória, em ordem aleatória, com saída colada em um bloco de notas e sem nenhuma garantia de integridade. Informação volátil se perde, a evidência fica sem valor probatório e cada analista coleta de um jeito diferente.

O **Pente-fino Forense** automatiza essa primeira etapa da resposta a incidentes. Ele segue a metodologia da **NIST SP 800-86**, os princípios de preservação da **ISO/IEC 27037** e a ordem de volatilidade da **RFC 3227**.

> [!IMPORTANT]
> Ferramenta **defensiva**, para uso por equipes de segurança e resposta a incidentes em equipamentos sob sua responsabilidade ou com **autorização formal**.

## O que o torna diferente

KAPE, Velociraptor, CyLR e UAC resolvem bem a coleta. Transformar a coleta em decisão costuma exigir um especialista e outras ferramentas. O [comparativo medido](docs/COMPARATIVO.md) mostra o que o Pente-fino, o UAC, o Velociraptor e o CyLR trazem nos mesmos cenários, com os limites da medição. O Pente-fino Forense foi feito para equipes brasileiras pequenas e médias, que nem sempre têm esse especialista:

| Diferencial | O que entrega |
|---|---|
| **Relatório de triagem automático** | Ao final da coleta, um relatório HTML (abre offline) com a conclusão em uma frase, achados por severidade, técnica MITRE ATT&CK, explicação em linguagem simples e o que fazer em cada caso. [Saiba mais](docs/ANALISE.md) |
| **Comparação com a linha de base** | Colete a máquina saudável antes; no incidente, o relatório mostra **só o que mudou** em 24 categorias (contas, serviços, tarefas, chaves Run, cron, SUID, portas...). O que já existia perde prioridade e o ruído cai. |
| **Pronto para a LGPD** | Gera o rascunho da comunicação de incidente à ANPD conforme a Resolução CD/ANPD nº 15/2024, já preenchido com os fatos técnicos, a data provável da ocorrência, os sistemas afetados e as medidas tomadas. |
| **Cadeia de custódia com valor probatório** | Assinatura digital Ed25519 do pacote e carimbo do tempo RFC 3161 de uma autoridade independente, com guia para assinar também com certificado ICP-Brasil. [Saiba mais](docs/ASSINATURA.md) |
| **Linha do tempo interativa** | Processos, eventos do Windows, journal, Prefetch, BAM, UserAssist, Amcache, USB, detecções Sigma e achados numa única linha do tempo em UTC, com histograma clicável (período, intervalo e aproximação), busca e filtro por fonte; aguenta 100 mil eventos no mesmo arquivo HTML. Os achados têm busca e filtros por severidade, técnica, categoria e origem da regra. |
| **Análise profunda própria** | Leitores próprios de EVTX, Prefetch (inclusive o comprimido do Windows 10/11) e registro (aplicando os logs de transação), conferidos na CI contra as ferramentas de Eric Zimmerman, e 2 mil regras Sigma do SigmaHQ. Funciona também no Linux. |
| **Nota de risco por máquina** | De 0 a 100, com a conta explicada, para decidir qual equipamento investigar primeiro. |
| **IOCs e YARA** | Procura hashes, IPs e domínios de inteligência de ameaças (aceita a notação `1.2.3[.]4`) e roda regras YARA sobre os arquivos coletados. |
| **Do volátil ao bloqueado** | Captura de RAM integrada (AVML/WinPmem), leitor NTFS próprio que copia direto do disco a `$MFT`, o `$UsnJrnl:$J` e o `$LogFile` (mesmo com a MFT muito fragmentada), e arquivos que o Windows mantém travados (NTUSER.DAT, UsrClass.dat e Amcache lidos do NTFS; SRUM via cópia de sombra temporária). |
| **Em português, para quem não é especialista** | Interface, relatório, registros e um [guia passo a passo](docs/GUIA_EQUIPES.md) para equipes sem analista forense, alinhado à NIST SP 800-61, NIST SP 800-86 e ISO/IEC 27037. |

<p align="center"><img src="docs/img/relatorio.png" alt="Relatório de triagem gerado após um ataque simulado em laboratório" width="820"></p>
<p align="center"><sub>Topo do relatório de um servidor Linux com ataque simulado em laboratório. As demais telas estão no <a href="docs/MANUAL.md">manual</a>.</sub></p>

## Recursos

| | |
|---|---|
| **Binário único, sem instalação** | Escrito em Go, com cinco dependências externas diretas, todas com versão fixada. Roda a partir de um pendrive, sem Python, sem .NET e sem instalar nada no equipamento investigado. |
| ⏱ **Ordem de volatilidade** | Coleta primeiro o que se perde mais rápido (processos e conexões) e por último o que persiste (logs e arquivos). |
| **SHA-256 de tudo** | Cada evidência tem seu hash calculado no momento em que é gravada. O manifesto, o pacote final e o próprio executável da ferramenta também têm hash. |
| **Cadeia de custódia** | Gera o registro com caso, responsável, equipamento, horários em UTC, ferramenta e hashes, além de campos para assinar as transferências. |
| **Pacote cifrado** | Com `-cifrar`, o pacote sai cifrado com a chave pública da equipe (formato [age](https://age-encryption.org)) e as cópias em claro são apagadas: pode ficar no equipamento, numa pasta de rede ou num armazenamento de terceiros. Só a chave privada abre (`pentefino decifrar`). |
| **Coleta remota** | `pentefino remoto` coleta em várias máquinas em paralelo, por SSH (Linux) e WinRM (Windows): leva o binário, coleta, traz o pacote conferindo o hash e apaga o que levou. Quem disparou fica na cadeia de custódia. Ver [docs/REMOTO.md](docs/REMOTO.md); para disparar por Ansible, PsExec, GPO ou Intune, [docs/DISPARO.md](docs/DISPARO.md). |
| **Consolidação entre máquinas** | `pentefino consolidar` cruza as coletas de um incidente: máquinas por ordem de risco, o que é raro (existe em uma só entre as parecidas), em quais máquinas cada indicador apareceu e o **mapa do incidente**: quem acessou quem, com qual conta e em que ordem, com a linha do tempo de todas as máquinas numa lista só e o aviso das máquinas internas que faltou coletar. |
| **Envio do pacote** | Com `-enviar`, o pacote vai para uma URL pré-assinada (S3, MinIO, Azure Blob, GCS) ou para uma pasta de rede. Repete a tentativa quando a rede cai e confere o que chegou ao destino; a assinatura da URL nunca aparece em tela, log ou recibo. |
| **Exportação** | `pentefino exportar` leva a linha do tempo e os achados para o Timesketch, o Elastic/OpenSearch/Wazuh (ECS 8.11), o formato `l2tcsv` do log2timeline e o bodyfile do `mactime`. A CI importa de verdade em cada um. Ver [docs/EXPORTACAO.md](docs/EXPORTACAO.md). |
| **História do incidente** | O relatório conta o que os indícios sugerem que aconteceu, em ordem e por etapa do ataque, diz o que a narrativa não consegue responder e lista o que fazer agora e o que não fazer. Quem não é da área entende; quem é chega aos achados de origem. |
| **Disco montado e amostras** | `-raiz` coleta de um disco de máquina desligada ou de uma imagem montada, inclusive disco de Windows lido num Linux. `-amostras` leva os arquivos suspeitos num pacote à parte, sempre cifrado, para análise de malware. Ver [docs/DISCO_E_AMOSTRAS.md](docs/DISCO_E_AMOSTRAS.md). |
| **Contenção que pode ser desfeita** | Com o pacote selado, `pentefino conter` isola a máquina da rede mantendo o endereço da equipe, bloqueia uma conta local ou suspende um processo, no Linux e no Windows. Confere o pacote antes, mostra o que vai fazer, não corta o acesso de quem opera e grava cada medida, com o modo de desfazer, num registro encadeado ao lado do pacote. `-desfazer` devolve o estado de antes. Ver [docs/CONTER.md](docs/CONTER.md). |
| **Explicação opcional por IA** | `pentefino explicar` pede a um modelo de linguagem, local por padrão, um texto em linguagem comum sobre os achados. O modelo recebe só um resumo com máquinas, usuários, endereços e caminhos trocados por apelidos; o que foi enviado fica gravado e o texto sai marcado como gerado. Nunca roda na coleta. [docs/EXPLICAR.md](docs/EXPLICAR.md) |
| **Central automática** | `pentefino central` fica rodando na máquina da equipe: recebe os pacotes dos coletores, confere o selo, decifra, analisa, atualiza o consolidado, agrupa por caso (estado, responsável, anotações com data e autor, mapa do incidente do caso) e avisa por webhook quando há comprometimento provável. Pacote adulterado vai para a quarentena. Ver [docs/CENTRAL.md](docs/CENTRAL.md). |
| **Menos falso positivo** | Exceções da equipe com motivo, autor e validade (o achado aceito continua visível, fora da nota de risco), lista de hashes conhecidos da imagem padrão e consulta opcional de reputação no VirusTotal ou MalwareBazaar, só com o hash. Ver [docs/REPUTACAO.md](docs/REPUTACAO.md). |
| **Regras da equipe** | Além das regras próprias, do Sigma, de IOC e de YARA, a equipe escreve detecções em YAML sobre qualquer arquivo de texto, CSV ou JSONL do pacote, valida e testa contra uma coleta antes de usar. Ver [docs/REGRAS.md](docs/REGRAS.md). |
| **Relatório técnico em PDF** | Além do relatório HTML, a análise grava `relatorio_tecnico.pdf`, organizado pelas fases do NIST SP 800-86 (coleta, exame, análise e relato), com o SHA-256 de cada artefato em anexo: é o documento para anexar a laudo, chamado ou registro do incidente. |
| **Release verificável** | Build reproduzível (o mesmo commit gera os mesmos binários, byte a byte), SBOM CycloneDX e `SHA256SUMS` assinado em cada release com a [chave de release](docs/chave_release_publica.pem) (impressão digital `76cd:1928:36db:7c0a:71aa:463c:9043:9cf2`). Ver [docs/RELEASE.md](docs/RELEASE.md). |
| **Verificação posterior** | O comando `verificar` recalcula os hashes e aponta qualquer arquivo alterado, removido ou acrescentado depois da coleta. |
| **Resistente a adulteração local** | Só executa programas de diretórios do sistema, com `PATH` controlado. No Linux, processos e conexões são lidos direto do `/proc`, sem depender de `ps` ou `ss`, que um atacante pode ter trocado. |
| **Detecta binários apagados** | No Linux, calcula o hash do executável de cada processo via `/proc/<pid>/exe`, o que funciona mesmo depois que o malware apagou o próprio arquivo do disco. |
| **Leitores próprios dos artefatos** | EVTX, Prefetch, registro, diário USN, atalhos, Jump Lists, histórico de navegadores (SQLite), wtmp/btmp e auditd são interpretados por código da própria ferramenta e conferidos com as ferramentas de referência. A coleta de um Windows pode ser analisada num Linux. |
| **Falha isolada e transparente** | Um artefato que falha não interrompe a coleta, e tudo o que não pôde ser coletado fica registrado com o motivo. |
| **Em português** | Interface, nomes de pastas e registro de custódia em português. |

## Início rápido

> O [manual](docs/MANUAL.md) descreve a ferramenta inteira, com as telas de uma execução real. Primeira vez? O [início rápido em 5 minutos](docs/INICIO_RAPIDO.md) leva da suspeita ao relatório sem pressupor experiência. Já sabe o tipo de incidente? Vá aos [playbooks por cenário](docs/PLAYBOOKS.md).

### 1. Obtenha o executável

Baixe o binário do seu sistema na página de [Releases](../../releases) e confira o hash com o arquivo `SHA256SUMS` publicado junto (a assinatura dele e a reprodução do build estão em [docs/RELEASE.md](docs/RELEASE.md)):

| Sistema | Arquivo |
|---|---|
| Windows 64 bits | `pentefino_windows_amd64.exe` |
| Windows ARM | `pentefino_windows_arm64.exe` |
| Linux 64 bits | `pentefino_linux_amd64` |
| Linux ARM (ex.: Graviton, Raspberry Pi 64 bits) | `pentefino_linux_arm64` |

Para a estação de análise e para o servidor da central há também pacotes `.deb` e `.rpm`, uma imagem de contêiner da central e manifestos para winget, Scoop e Homebrew, todos na mesma release e cobertos pelo `SHA256SUMS`: veja [Instalar por pacote](docs/RELEASE.md#instalar-por-pacote). Na máquina investigada, use sempre o binário solto numa mídia externa.

Ou compile a partir do código, como explicado em [Compilar a partir do código](#compilar-a-partir-do-código).

> **Sem terminal:** dois cliques no executável abrem um assistente que pergunta o que aconteceu, escolhe o perfil de coleta, pede a permissão de administrador, coleta e abre o relatório. O restante desta seção é para quem prefere a linha de comando.

### 2. Copie para uma mídia externa

Leve o executável num pendrive ou compartilhamento de rede e grave a coleta **nesse mesmo destino**. Assim você evita escrever no disco do equipamento investigado, onde poderia sobrescrever arquivos apagados que ainda são recuperáveis.

### 3. Execute como administrador

**Windows**, num PowerShell aberto como administrador:

```powershell
E:\pentefino_windows_amd64.exe coletar -caso INC-2027-001 -responsavel "Daniel" -saida E:\coletas
```

**Linux**:

```bash
sudo /media/usb/pentefino_linux_amd64 coletar -caso INC-2027-001 -responsavel "Daniel" -saida /media/usb/coletas
```

A coleta mostra o progresso na tela e termina com a conclusão da análise (exemplo ilustrativo):

```text
2027-01-15T12:00:00.000Z pentefino-forense v0.1.0 | caso INC-2027-001 | responsável Daniel
2027-01-15T12:00:00.000Z host SRV-WEB01 (linux/amd64) | perfil rapido | privilegiado: true
2027-01-15T12:00:00.001Z sha256 da ferramenta: 7fdbe07b...
2027-01-15T12:00:00.001Z [1/37] sistema.host: Identificação do host, relógio e interfaces
2027-01-15T12:00:00.004Z [2/37] processos.proc: Processos lidos de /proc, com hash do executável
...
2027-01-15T12:00:41.210Z concluído em 41s: 52 ok, 0 parciais, 0 falhas, 6 indisponíveis, 0 ignorados
pacote: /media/usb/coletas/SRV-WEB01_INC-2027-001_20270115T120000Z.zip
sha256 do pacote: 9f2c41d07a8e6b35c1f04e2a7d9b8c63e5a1f0d2b47c86e93a5d0f1b2c3e4a57
Registre este hash no formulário de cadeia de custódia.

ANÁLISE: Comprometimento provável: isole o equipamento da rede e acione o plano de resposta a incidentes.
achados: 2 crítica, 3 alta, 2 média, 1 baixa, 0 info | 9 mudanças desde a linha de base
  [crítica] Força bruta seguida de login bem-sucedido a partir de 203.0.113.77
  [crítica] Processo com executável apagado: kdevtmpfsi
  [alta] Chaves SSH autorizadas: 1 item novo desde a linha de base
relatório: /media/usb/coletas/SRV-WEB01_INC-2027-001_20270115T120000Z_analise/relatorio.html
```

### 4. Anote o hash e verifique quando receber

Anote o SHA-256 do pacote no formulário de custódia. Quem receber a evidência confere a integridade com:

```bash
pentefino verificar SRV-WEB01_INC-2027-001_20270115T120000Z.zip
```

```text
pacote: hash confere com SRV-WEB01_INC-2027-001_20270115T120000Z.zip.sha256
caso INC-2027-001 | host SRV-WEB01 | coleta 2027-01-15T12:00:00Z | 58 arquivos conferidos
RESULTADO: íntegro, todos os hashes conferem
```

Se algo foi alterado, a saída aponta exatamente o quê:

```text
  sistema/uname.txt                                            hash divergente
  intruso.txt                                                  não consta do manifesto
erro: RESULTADO: 2 divergência(s) encontrada(s)
```

## Comandos e opções

| Comando | O que faz |
|---|---|
| `pentefino coletar [opções]` | Executa a coleta no equipamento atual |
| `pentefino verificar [-chave-publica chave.pem] [-raizes pasta] <pasta, .zip ou PDF assinado>` | Confere a integridade de uma coleta e, se houver, a assinatura, o carimbo do tempo e a assinatura com certificado digital (`.p7s` ou dentro do PDF) |
| `pentefino analisar [-base BASE.zip] [-ioc iocs.txt] [-yara regras.yar] [-sigma pasta] [-sem-sigma] [-simbolos pasta] <coleta>` | Gera relatório, linha do tempo, nota de risco e rascunho ANPD de uma coleta (o `coletar` já faz isso ao final) |
| `pentefino simbolos [-saida pasta] [-listar] [-pdb ntkrnlmp.pdb] <coleta ou imagem>` | Prepara os símbolos do kernel do Windows para a análise da imagem de memória (`analisar -simbolos pasta`). Roda na máquina de análise; baixa o PDB público do kernel e só envia a identificação dele |
| `pentefino exportar [-formato timesketch,ecs,ecs-bulk,l2tcsv,bodyfile] [-saida pasta] <coleta>` | Exporta a linha do tempo e os achados para Timesketch, Elastic (ECS), log2timeline e `mactime` ([docs/EXPORTACAO.md](docs/EXPORTACAO.md)) |
| `pentefino interpretar [-tipo ...] [-sigma] <arquivo>...` | Lê artefatos avulsos (`.evtx`, `.pf`, hives do registro, `$UsnJrnl:$J`, `$MFT`, `SRUDB.dat` e outros bancos ESE, `.lnk`, Jump Lists, bancos SQLite, wtmp/btmp, `audit.log`) e escreve JSON, um objeto por linha |
| `pentefino chaves -saida pasta` | Gera o par de chaves da equipe para assinar pacotes |
| `pentefino assinar -chave chave.pem [-certificado titular.pfx] [-tsa padrao] <pacote.zip ou relatorio.pdf>` | Assina um pacote e obtém carimbo do tempo RFC 3161; com `-certificado`, assina também com certificado ICP-Brasil A1 (CAdES no pacote, PAdES no PDF) |
| `pentefino listar [-so windows\|linux] [-perfil rapido\|completo\|<cenário>] [-definicoes pasta] [-markdown]` | Lista os artefatos que serão coletados |
| `pentefino chaves -cifragem [-saida pasta]` | Gera o par de chaves de cifragem do pacote |
| `pentefino decifrar -chave <privada> [-saida pasta] <pacote.zip.age>` | Abre um pacote cifrado e confere o hash registrado na coleta |
| `pentefino remoto -caso <id> -responsavel <nome> [-alvos arquivo] [usuario@maquina ...]` | Coleta em várias máquinas por SSH ou WinRM e traz os pacotes |
| `pentefino consolidar [-ioc arquivo] [-saida pasta] <pasta ou pacotes...>` | Cruza várias coletas: ordem de risco, itens raros e indicadores por máquina |
| `pentefino enviar [-tentativas N] <URL ou pasta> <pacote>` | Envia um pacote já coletado e grava o recibo (`.envio.json`) |
| `pentefino perfis [-markdown] [-definicoes pasta]` | Mostra os perfis por cenário e as perguntas que cada um responde |
| `pentefino definicoes -exportar pasta` / `-validar pasta` | Exporta as definições embutidas como ponto de partida, ou valida as definições da equipe |
| `pentefino versao` | Mostra a versão, o sistema e a arquitetura |

**Opções de `coletar`:**

| Opção | Padrão | Descrição |
|---|---|---|
| `-caso` | **obrigatório** | Identificador do caso ou incidente (ex.: número do chamado) |
| `-responsavel` | **obrigatório** | Nome de quem executa a coleta |
| `-saida` | pasta atual | Pasta de destino. Prefira mídia externa ou rede |
| `-perfil` | `rapido` | `rapido` ou `completo` (veja abaixo) |
| `-obs` | | Observações que vão para o registro de custódia |
| `-max-arquivo` | `512` | Tamanho máximo, em MB, de arquivo copiado ou com hash calculado |
| `-timeout` | `2m` | Tempo limite padrão por artefato |
| `-sem-zip` | desligado | Não empacota a coleta em `.zip` |
| `-direto-no-zip` | desligado | Grava os artefatos direto no `.zip`, sem a pasta aberta ao lado. Escreve bem menos no destino, o que conta em pendrive lento e em pasta de rede. Se a coleta for interrompida à força, o pacote fica incompleto |
| `-analisar` | ligado | Gera o relatório de triagem ao final, numa pasta `_analise` ao lado do pacote (use `-analisar=false` para desligar) |
| `-base` | | Coleta de linha de base para o relatório mostrar o que mudou |
| `-memoria` | | Captura a RAM antes de tudo: caminho do AVML/WinPmem, ou `auto` para procurar ao lado do executável. A análise lê a imagem (experimental): processos, regiões de memória, processo escondido, módulos do kernel (inclusive o que se esconde), trecho injetado e YARA por processo; no Linux também os soquetes. No Linux, a coleta guarda junto os tipos e os símbolos do kernel; no Windows, os símbolos vêm do `pentefino simbolos` |
| `-chave` | | Chave privada da equipe para assinar o pacote ao final |
| `-tsa` | | URL de carimbo do tempo RFC 3161 (`padrao` = DigiCert). Requer internet |
| `-definicoes` | | Pasta com definições de artefatos da equipe (`*.yaml`), somadas às embutidas. Veja [docs/DEFINICOES.md](docs/DEFINICOES.md) |
| `-max-total` | `0` (sem limite) | Tamanho máximo, em MB, da coleta inteira. Atingido o limite, o restante é ignorado e o corte fica no manifesto |
| `-raiz` | desligado | Coleta de um disco montado nesta pasta, em vez da máquina atual (`-so`, `-host`). Ver docs/DISCO_E_AMOSTRAS.md |
| `-amostras` | desligado | Chave pública de cifragem: copia os arquivos apontados pelos achados altos e críticos para `<coleta>_amostras.zip.age` |
| `-cifrar` | desligado | Chave pública de cifragem da equipe (`age1...` ou arquivo). O pacote sai como `.zip.age`, as cópias em claro são apagadas e o relatório só é gerado se `-analisar` for pedido |
| `-enviar` | desligado | Destino do pacote ao final: URL `https` pré-assinada para PUT ou pasta de rede. Com `{arquivo}` no caminho, manda também hash, assinatura e carimbo |
| `-silencioso` | desligado | Não escreve no console, para disparo por GPO, Intune ou agendador. O progresso fica em `coleta.log` |

### Perfis

| Perfil | Quando usar | O que inclui |
|---|---|---|
| **`rapido`** | Primeira resposta, quando é preciso decidir sobre isolamento em minutos | Processos, conexões, sessões, rede, contas, persistência, logs principais e arquivos em pastas temporárias |
| **`completo`** | Incidente confirmado ou equipamento crítico | Tudo do rápido, mais hives do registro, `$MFT`, `$UsnJrnl:$J` e `$LogFile` lidos do disco em modo bruto, arquivos bloqueados via cópia de sombra (NTUSER.DAT, UsrClass.dat, Amcache, SRUM), logs de eventos adicionais, regras de firewall, `lsof`, logs web, binários SUID e executáveis alterados recentemente |

Além desses dois, há **perfis por cenário**, que escolhem os artefatos pelo tipo de incidente e registram no relatório as perguntas a responder. A lista vem de `pentefino perfis`, e a equipe pode criar os seus ([docs/PERFIS.md](docs/PERFIS.md)):

| Perfil | Quando usar |
|---|---|
| **`volateis`** | Primeiros minutos, antes de isolar ou desligar: só processos, conexões e sessões |
| **`ransomware`** | Máquina cifrada: entrada, execução, persistência, defesas desligadas e rastros apagados |
| **`vazamento`** | Suspeita de cópia ou envio de dados: arquivos abertos, mídia removível, navegador e conexões |
| **`conta-comprometida`** | Login estranho ou conta criada sem autorização: origem, força bruta e acessos deixados para trás |
| **`servidor-web`** | Site invadido: webshell, comandos lançados pelo servidor web, escalada e persistência |
| **`conteineres`** | Servidor de contêineres ou nó de Kubernetes: contêiner com acesso à máquina, programa que não veio da imagem, processo fora do isolamento e o que foi feito pelo servidor da API |

## O que é coletado

A coleta acontece em seis fases, da mais volátil para a menos volátil:

```mermaid
flowchart LR
    A["1. Memória e processos<br/><sub>processos, conexões, sessões</sub>"] --> B["2. Rede<br/><sub>ARP, rotas, DNS, firewall</sub>"]
    B --> C["3. Sistema e contas<br/><sub>SO, usuários, logins</sub>"]
    C --> D["4. Persistência<br/><sub>serviços, tarefas, autostart</sub>"]
    D --> E["5. Logs e execução<br/><sub>EVTX, syslog, históricos</sub>"]
    E --> F["6. Arquivos e registro<br/><sub>hives, temporários, SUID</sub>"]
    style A fill:#e74c3c,color:#fff
    style B fill:#e67e22,color:#fff
    style C fill:#f1c40f,color:#000
    style D fill:#2ecc71,color:#000
    style E fill:#3498db,color:#fff
    style F fill:#9b59b6,color:#fff
```

<details>
<summary><b>Windows (61 artefatos)</b></summary>

| Fase | Artefato | Descrição | Perfil | Admin |
|---|---|---|---|---|
| 1. Memória e processos | `sistema.host` | Identificação do host, relógio e interfaces | rapido |  |
| 1. Memória e processos | `processos.cim` | Processos com linha de comando, pai e hash do executável | rapido |  |
| 1. Memória e processos | `sistema.modulos_kernel` | Módulos do kernel carregados (kernel, HAL e drivers), com base e tamanho | rapido |  |
| 1. Memória e processos | `processos.tasklist` | Processos com usuário e janela (tasklist /v) | rapido |  |
| 1. Memória e processos | `processos.servicos` | Serviços hospedados por processo (tasklist /svc) | rapido |  |
| 1. Memória e processos | `rede.conexoes` | Conexões de rede com PID | rapido |  |
| 1. Memória e processos | `rede.conexoes_binario` | Conexões de rede com executável (netstat -b) | rapido | sim |
| 1. Memória e processos | `sessoes.usuarios` | Sessões de usuário (query user) | rapido |  |
| 1. Memória e processos | `sessoes.smb_entrada` | Sessões SMB de entrada | rapido | sim |
| 2. Rede | `rede.dns_cache` | Cache de DNS | rapido |  |
| 2. Rede | `rede.arp` | Tabela ARP | rapido |  |
| 2. Rede | `rede.rotas` | Tabela de rotas | rapido |  |
| 2. Rede | `rede.interfaces` | Configuração IP | rapido |  |
| 2. Rede | `rede.unidades_mapeadas` | Unidades de rede mapeadas | rapido |  |
| 2. Rede | `rede.compartilhamentos` | Compartilhamentos locais | rapido |  |
| 2. Rede | `rede.firewall` | Estado do firewall | rapido |  |
| 2. Rede | `rede.firewall_regras` | Regras do firewall | completo |  |
| 2. Rede | `rede.hosts` | Arquivo hosts | rapido |  |
| 3. Sistema e contas | `sistema.systeminfo` | Informações do sistema e hotfixes | rapido |  |
| 3. Sistema e contas | `sistema.instalacao` | Data de instalação do Windows, em UTC | rapido |  |
| 3. Sistema e contas | `contas.usuarios_locais` | Contas locais | rapido |  |
| 3. Sistema e contas | `contas.administradores` | Membros do grupo Administradores | rapido |  |
| 3. Sistema e contas | `contas.whoami` | Contexto de execução da coleta | rapido |  |
| 3. Sistema e contas | `sistema.programas` | Programas instalados | rapido |  |
| 3. Sistema e contas | `sistema.defender` | Status, exclusões e detecções do Microsoft Defender | rapido |  |
| 4. Persistência | `persistencia.tarefas` | Tarefas agendadas | rapido |  |
| 4. Persistência | `persistencia.tarefas_detalhe` | Tarefas agendadas com ações e última execução | rapido |  |
| 4. Persistência | `persistencia.servicos` | Serviços e binários | rapido |  |
| 4. Persistência | `persistencia.run_keys` | Chaves Run/RunOnce, Winlogon e Session Manager | rapido |  |
| 4. Persistência | `persistencia.wmi` | Assinaturas de eventos WMI | rapido | sim |
| 4. Persistência | `persistencia.inicializar` | Pastas Inicializar (Startup) | rapido |  |
| 5. Logs e execução | `logs.eventos_chave` | Eventos-chave dos últimos 30 dias (logon, contas, serviços, PowerShell, Defender) em CSV | rapido | sim |
| 5. Logs e execução | `logs.evtx.security` | Log de eventos Security | rapido | sim |
| 5. Logs e execução | `logs.evtx.system` | Log de eventos System | rapido | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-powershell_operational` | Log de eventos Microsoft-Windows-PowerShell/Operational | rapido | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-sysmon_operational` | Log de eventos Microsoft-Windows-Sysmon/Operational | rapido | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-windows_defender_operational` | Log de eventos Microsoft-Windows-Windows Defender/Operational | rapido | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-terminalservices-localsessionmanager_operational` | Log de eventos Microsoft-Windows-TerminalServices-LocalSessionManager/Operational | rapido | sim |
| 5. Logs e execução | `logs.evtx.application` | Log de eventos Application | completo | sim |
| 5. Logs e execução | `logs.evtx.windows_powershell` | Log de eventos Windows PowerShell | completo | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-taskscheduler_operational` | Log de eventos Microsoft-Windows-TaskScheduler/Operational | completo | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-terminalservices-remoteconnectionmanager_operational` | Log de eventos Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational | completo | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-wmi-activity_operational` | Log de eventos Microsoft-Windows-WMI-Activity/Operational | completo | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-bits-client_operational` | Log de eventos Microsoft-Windows-Bits-Client/Operational (downloads via BITS), usado pelas regras Sigma | completo | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-codeintegrity_operational` | Log de eventos Microsoft-Windows-CodeIntegrity/Operational (drivers e binários bloqueados ou sem assinatura), usado pelas regras Sigma | completo | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-windows_firewall_with_advanced_security_firewall` | Log de eventos Microsoft-Windows-Windows Firewall With Advanced Security/Firewall (alterações de regras do firewall), usado pelas regras Sigma | completo | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-applocker_exe_and_dll` | Log de eventos Microsoft-Windows-AppLocker/EXE and DLL (execuções permitidas e bloqueadas pelo AppLocker), usado pelas regras Sigma | completo | sim |
| 5. Logs e execução | `logs.historico_powershell` | Histórico PSReadLine dos usuários | rapido |  |
| 5. Logs e execução | `logs.iis` | Logs de acesso do IIS (requisições ao servidor web) | completo | sim |
| 5. Logs e execução | `execucao.prefetch` | Arquivos Prefetch (evidência de execução) | rapido | sim |
| 6. Arquivos e registro | `ntfs.mft` | $MFT do volume do sistema, lida do disco em modo bruto | completo | sim |
| 6. Arquivos e registro | `ntfs.usnjrnl` | Diário de alterações do NTFS ($UsnJrnl:$J): criação, renomeação e exclusão de arquivos | completo | sim |
| 6. Arquivos e registro | `ntfs.logfile` | Log de transações do NTFS ($LogFile) | completo | sim |
| 6. Arquivos e registro | `registro.usuarios_amcache` | NTUSER.DAT, UsrClass.dat e Amcache.hve com seus logs de transação, lidos do NTFS em modo bruto (sem cópia de sombra) | rapido | sim |
| 6. Arquivos e registro | `arquivos.bloqueados` | Arquivos bloqueados (SRUM e logs dos hives do sistema) via cópia de sombra temporária | completo | sim |
| 6. Arquivos e registro | `arquivos.recentes` | Atalhos de arquivos recentes e Jump Lists dos usuários (arquivos e pastas abertos, inclusive em mídia removível e na rede) | rapido |  |
| 6. Arquivos e registro | `navegadores.historico` | Histórico e downloads do Chrome, Edge, Brave e Firefox de cada usuário, lidos do NTFS em modo bruto (os bancos ficam bloqueados com o navegador aberto) | completo | sim |
| 6. Arquivos e registro | `registro.system` | Hive HKLM\SYSTEM (Shimcache, BAM, serviços, USB) | rapido | sim |
| 6. Arquivos e registro | `registro.software` | Hive HKLM\SOFTWARE | completo | sim |
| 6. Arquivos e registro | `registro.sam` | Hive HKLM\SAM | completo | sim |
| 6. Arquivos e registro | `registro.security` | Hive HKLM\SECURITY | completo | sim |
| 6. Arquivos e registro | `arquivos.web` | Arquivos das pastas de sites (IIS, XAMPP), com data e hash, para achar webshell e página alterada | completo |  |
| 6. Arquivos e registro | `arquivos.temporarios` | Arquivos em pastas temporárias e públicas, com hash | rapido |  |

</details>

<details>
<summary><b>Linux (52 artefatos)</b></summary>

| Fase | Artefato | Descrição | Perfil | Admin |
|---|---|---|---|---|
| 1. Memória e processos | `sistema.host` | Identificação do host, relógio e interfaces | rapido |  |
| 1. Memória e processos | `processos.proc` | Processos lidos de /proc, com hash do executável | rapido |  |
| 1. Memória e processos | `processos.isolamento` | Grupo de controle (cgroup) e espaços de nomes de cada processo: diz a que contêiner o processo pertence e se continua isolado | rapido |  |
| 1. Memória e processos | `processos.ps` | Árvore de processos (ps) | rapido |  |
| 1. Memória e processos | `rede.conexoes_proc` | Conexões lidas de /proc/net, com processo dono | rapido |  |
| 1. Memória e processos | `rede.conexoes` | Conexões e sockets em escuta, com processo (ss) | rapido |  |
| 1. Memória e processos | `processos.arquivos_abertos` | Arquivos e sockets abertos (lsof) | completo |  |
| 1. Memória e processos | `sessoes.ativas` | Usuários com sessão ativa | rapido |  |
| 1. Memória e processos | `sistema.modulos` | Módulos do kernel carregados | rapido |  |
| 2. Rede | `rede.interfaces` | Endereços das interfaces | rapido |  |
| 2. Rede | `rede.rotas` | Tabela de rotas | rapido |  |
| 2. Rede | `rede.vizinhos` | Tabela ARP/vizinhos | rapido |  |
| 2. Rede | `rede.firewall_nft` | Regras de firewall (nftables) | rapido | sim |
| 2. Rede | `rede.firewall_iptables` | Regras de firewall (iptables) | rapido | sim |
| 2. Rede | `rede.config` | hosts, resolv.conf e nsswitch | rapido |  |
| 3. Sistema e contas | `sistema.uname` | Kernel e versão | rapido |  |
| 3. Sistema e contas | `sistema.release` | Distribuição | rapido |  |
| 3. Sistema e contas | `sistema.uptime` | Tempo ligado e carga | rapido |  |
| 3. Sistema e contas | `sistema.montagens` | Sistemas de arquivos montados | rapido |  |
| 3. Sistema e contas | `sistema.disco` | Uso de disco | rapido |  |
| 3. Sistema e contas | `contas.arquivos` | passwd, group e sudoers | rapido |  |
| 3. Sistema e contas | `contas.ultimos_logins` | Últimos logins (wtmp) | rapido |  |
| 3. Sistema e contas | `contas.logins_falhos` | Logins falhos (btmp) | rapido | sim |
| 3. Sistema e contas | `contas.wtmp` | Registros binários de sessão: wtmp (logins, logouts e inicializações) e utmp (sessões abertas) | rapido |  |
| 3. Sistema e contas | `contas.btmp` | Registro binário das tentativas de login com falha (btmp) | rapido | sim |
| 3. Sistema e contas | `contas.lastlog` | Último login por conta | rapido |  |
| 3. Sistema e contas | `sistema.pacotes` | Pacotes instalados | rapido |  |
| 3. Sistema e contas | `docker.conteineres` | Contêineres do Docker, inclusive os parados | rapido | sim |
| 3. Sistema e contas | `docker.inspecao` | Configuração completa de cada contêiner (docker inspect): imagem, comando, montagens, privilégios e rede | rapido | sim |
| 3. Sistema e contas | `docker.imagens` | Imagens do Docker, com identificador completo | rapido | sim |
| 3. Sistema e contas | `docker.redes` | Redes do Docker | rapido | sim |
| 3. Sistema e contas | `docker.volumes` | Volumes do Docker | rapido | sim |
| 3. Sistema e contas | `docker.alteracoes` | O que mudou na camada gravável de cada contêiner em relação à imagem (docker diff): arquivo novo, alterado ou apagado | rapido | sim |
| 3. Sistema e contas | `conteineres.camadas` | Camada gravável de cada contêiner em execução, de qualquer runtime: o que foi criado, alterado ou apagado depois da imagem, com modo, data e SHA-256 do que pode ser executado | rapido | sim |
| 3. Sistema e contas | `docker.processos` | Processos de cada contêiner em execução, com o PID na máquina (docker top) | rapido | sim |
| 3. Sistema e contas | `docker.eventos` | Eventos do Docker que o serviço ainda guarda (criação, início, exec, parada), em JSON | rapido | sim |
| 3. Sistema e contas | `podman.inspecao` | Configuração completa de cada contêiner do Podman (podman inspect) | rapido | sim |
| 3. Sistema e contas | `cri.pods` | Pods do nó vistos pelo runtime (containerd ou CRI-O), em JSON (crictl pods) | rapido | sim |
| 3. Sistema e contas | `cri.conteineres` | Contêineres do nó vistos pelo runtime, inclusive os parados, em JSON (crictl ps) | rapido | sim |
| 3. Sistema e contas | `cri.inspecao` | Configuração completa de cada contêiner do runtime (crictl inspect): imagem, comando, montagens, privilégios | rapido | sim |
| 3. Sistema e contas | `cri.inspecao_pods` | Configuração de cada pod no runtime (crictl inspectp): espaços de nomes da máquina, rótulos e anotações | rapido | sim |
| 3. Sistema e contas | `cri.imagens` | Imagens guardadas no runtime do nó (crictl images) | rapido | sim |
| 3. Sistema e contas | `k8s.manifestos_estaticos` | Manifestos de pods estáticos do nó: o kubelet executa o que estiver nesta pasta, sem passar pelo servidor da API | rapido |  |
| 3. Sistema e contas | `k8s.kubelet` | Configuração do kubelet (autenticação anônima, porta de leitura, pasta de pods estáticos). Não copia chaves nem credenciais | rapido |  |
| 4. Persistência | `persistencia.cron` | Crontabs do sistema e de usuários | rapido |  |
| 4. Persistência | `persistencia.cron_alvos` | Arquivos executados pelos agendamentos do cron: data, hash e, nos scripts, o conteúdo | rapido |  |
| 4. Persistência | `persistencia.systemd_units` | Unidades systemd ativas | rapido |  |
| 4. Persistência | `persistencia.systemd_arquivos` | Unidades systemd habilitadas | rapido |  |
| 4. Persistência | `persistencia.systemd_timers` | Timers systemd | rapido |  |
| 4. Persistência | `persistencia.systemd_locais` | Unidades criadas localmente (/etc e usuários) | rapido |  |
| 4. Persistência | `persistencia.preload` | ld.so.preload (indício de rootkit em userland) | rapido |  |
| 4. Persistência | `persistencia.ssh` | authorized_keys e configuração do sshd | rapido |  |
| 4. Persistência | `persistencia.shell_rc` | Arquivos de inicialização de shell | rapido |  |
| 5. Logs e execução | `logs.historico_shell` | Histórico de comandos dos usuários | rapido |  |
| 5. Logs e execução | `logs.autenticacao` | Logs de autenticação | rapido |  |
| 5. Logs e execução | `logs.sistema` | Logs gerais do sistema | rapido |  |
| 5. Logs e execução | `logs.web` | Logs de servidores web | completo |  |
| 5. Logs e execução | `logs.journal_recente` | Journal dos últimos 7 dias | rapido |  |
| 5. Logs e execução | `logs.dmesg` | Mensagens do kernel | rapido |  |
| 5. Logs e execução | `logs.k8s_auditoria` | Log de auditoria do servidor da API do Kubernetes, quando o nó é do plano de controle e a auditoria está ligada | rapido | sim |
| 5. Logs e execução | `logs.kubelet` | Registro do kubelet e do runtime de contêineres nos últimos 7 dias (journal) | rapido | sim |
| 6. Arquivos e registro | `arquivos.temporarios` | Arquivos em /tmp, /var/tmp e /dev/shm, com hash | rapido |  |
| 6. Arquivos e registro | `arquivos.web` | Arquivos das pastas de sites (Apache, Nginx), com data e hash, para achar webshell e página alterada | completo |  |
| 6. Arquivos e registro | `arquivos.suid` | Binários SUID/SGID | completo |  |
| 6. Arquivos e registro | `arquivos.modificados_7d` | Executáveis modificados nos últimos 7 dias em diretórios de sistema | completo |  |
| 6. Arquivos e registro | `arquivos.bodyfile` | Datas (acesso, modificação, mudança e criação), dono e permissões dos arquivos de sistema, no formato bodyfile do Sleuth Kit (mactime) | rapido |  |
| 6. Arquivos e registro | `arquivos.bodyfile_usuarios` | Bodyfile das pastas dos usuários e de aplicações (/home, /opt, /srv, /var/www) | completo |  |
| 6. Arquivos e registro | `navegadores.historico` | Histórico e downloads do Chrome, Chromium, Edge, Brave e Firefox de cada usuário | completo |  |

</details>

A coluna **Admin** indica artefatos que exigem privilégio administrativo. Sem ele, esses itens são registrados como `ignorado` e o restante da coleta continua normalmente.

### Destaques para a triagem

Alguns artefatos foram escolhidos por revelarem técnicas comuns de ataque (referências ao [MITRE ATT&CK](https://attack.mitre.org/)):

- **Processos com linha de comando, processo pai e hash do executável**: revelam PowerShell ofuscado, processos filhos estranhos (como Word abrindo `cmd.exe`) e binários conhecidos por inteligência de ameaças.
- **Chaves Run/RunOnce, Winlogon, serviços, tarefas agendadas e assinaturas WMI**: os mecanismos de persistência mais usados no Windows (T1547, T1543, T1053, T1546.003).
- **Exclusões do Microsoft Defender**: atacantes costumam adicionar exclusões antes de soltar o malware (T1562.001).
- **Cache DNS e conexões com PID**: mostram comunicação com servidores de comando e controle.
- **`ld.so.preload`, `authorized_keys`, crontabs (com os arquivos que eles executam e o conteúdo dos scripts) e unidades systemd locais**: persistência e rootkits de userland no Linux (T1574.006, T1098.004, T1053.003, T1543.002).
- **Diário USN, atalhos recentes e Jump Lists**: mostram programas criados, executados e apagados e os arquivos que cada usuário abriu, inclusive em pendrives e pastas de rede (T1070.004, T1005).
- **Histórico de navegadores** (perfil completo): cada download com URL, arquivo gravado, horário e, no Chrome e no Edge, o SHA-256 (T1105, T1204.002).
- **wtmp, btmp, auditd, bodyfile e Docker** no Linux: logins e falhas com origem, comandos executados mesmo que o histórico do shell tenha sido apagado, datas dos arquivos de sistema para o `mactime` e contêineres privilegiados ou com a raiz da máquina montada (T1611).
- **Contêineres e Kubernetes** no Linux: inventário do Docker, do Podman e do runtime do nó (`crictl`), a camada gravável de cada contêiner (o que foi criado ou alterado depois da imagem, com SHA-256), o grupo de controle e os espaços de nomes de cada processo, os manifestos de pods estáticos, a configuração do kubelet e o log de auditoria do servidor da API. A análise acusa o programa que não veio da imagem, o processo de contêiner que saiu do isolamento, o pod com acesso ao nó, o comando executado em pod, o papel de administrador concedido e a leitura de segredos (T1610, T1611, T1609, T1098, T1552.007).
- **Arquivos em `/tmp`, `/dev/shm`, `%TEMP%` e `C:\Users\Public`**: locais preferidos para deixar ferramentas e cargas maliciosas.

## Estrutura da coleta

```text
SRV-WEB01_INC-2027-001_20270115T120000Z/
├── manifesto.json            ← registro completo: cada artefato, comando, horários, status e SHA-256
├── SHA256SUMS                ← hashes no formato do sha256sum
├── cadeia_de_custodia.txt    ← registro de custódia para imprimir e assinar
├── coleta.log                ← log com horário UTC de cada passo
├── processos/                ← lista de processos, árvore, arquivos abertos
├── rede/                     ← conexões, interfaces, rotas, ARP, DNS, firewall
├── sessoes/                  ← usuários logados, sessões SMB
├── sistema/                  ← host, SO, montagens, pacotes, Defender
├── contas/                   ← usuários, administradores, últimos logins
├── persistencia/             ← serviços, tarefas, Run keys, cron, systemd, WMI
├── logs/                     ← EVTX, journal, syslog, auth.log, históricos
├── registro/                 ← hives SYSTEM, SOFTWARE, SAM e SECURITY (perfil completo)
├── ntfs/MFT                  ← $MFT lida do disco em modo bruto (perfil completo)
├── arquivos/C/$Extend/$UsnJrnl%3A$J ← diário de alterações do NTFS (perfil completo)
├── docker/                   ← contêineres, imagens, redes, volumes e docker inspect (Linux)
├── podman/, cri/             ← o mesmo inventário do Podman e do runtime do nó Kubernetes (crictl)
├── conteineres/camadas.jsonl ← o que mudou em cada contêiner depois da imagem (Linux)
├── arquivos/bodyfile.txt     ← datas e permissões dos arquivos de sistema, formato do mactime (Linux)
├── memoria/                  ← imagem da RAM (com -memoria)
└── arquivos/                 ← cópias de arquivos, preservando o caminho original
    ├── etc/passwd
    └── C/Users/ana/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt
SRV-WEB01_INC-2027-001_20270115T120000Z.zip
SRV-WEB01_INC-2027-001_20270115T120000Z.zip.sha256
SRV-WEB01_INC-2027-001_20270115T120000Z.zip.sig        ← assinatura (com -chave)
SRV-WEB01_INC-2027-001_20270115T120000Z.zip.tsr        ← carimbo do tempo (com -tsa)
SRV-WEB01_INC-2027-001_20270115T120000Z_analise/       ← fora do pacote de evidência
├── relatorio.html                ← relatório de triagem
├── relatorio_tecnico.pdf         ← relatório técnico pelas fases do NIST SP 800-86, com anexo de hashes
├── achados.json
├── linha_do_tempo.csv
├── execucoes.csv, arquivos_recentes.csv, usn.csv   ← Windows
├── navegacao.csv                 ← visitas e downloads dos navegadores (perfil completo)
├── sessoes.csv, auditd_execucoes.csv               ← Linux
├── mudancas_linha_de_base.csv    ← com -base
└── comunicado_anpd_rascunho.html ← e .md
```

Cada artefato recebe um **status** no manifesto:

| Status | Significado |
|---|---|
| `ok` | Coletado com sucesso |
| `parcial` | Gerou saída, mas com erro ou tempo limite excedido |
| `falha` | Não gerou saída utilizável |
| `indisponivel` | A ferramenta ou o arquivo não existe neste sistema |
| `ignorado` | Fora do perfil escolhido, sem privilégio ou acima do limite de tamanho |

Nada é omitido em silêncio. Saber o que **não** foi coletado, e por quê, também faz parte da documentação da evidência.

## Integridade e cadeia de custódia

A integridade é garantida em camadas:

```mermaid
flowchart TB
    T["SHA-256 do executável da ferramenta"] --> M
    E1["evidência 1 + SHA-256"] --> M["manifesto.json + SHA256SUMS"]
    E2["evidência 2 + SHA-256"] --> M
    E3["evidência N + SHA-256"] --> M
    M --> H["SHA-256 do manifesto<br/>(no registro de custódia)"]
    H --> Z["pacote .zip"]
    Z --> ZH["SHA-256 do pacote<br/>(anotado fora da coleta)"]
```

1. **Cada evidência** tem o SHA-256 calculado no mesmo fluxo em que é gravada, sem reler o arquivo depois.
2. O **manifesto** reúne todos os hashes, e o hash do manifesto vai para o registro de custódia.
3. O **pacote `.zip`** recebe um hash próprio, gravado ao lado dele e mostrado na tela para ser anotado num registro externo, como o formulário em papel ou o chamado do incidente.
4. O **hash da ferramenta** comprova qual versão exata do coletor foi usada.

Os hashes também podem ser conferidos sem a ferramenta, com utilitários padrão:

```bash
cd SRV-WEB01_INC-2027-001_20270115T120000Z && sha256sum -c SHA256SUMS
```

<details>
<summary><b>Exemplo de <code>cadeia_de_custodia.txt</code></b></summary>

```text
REGISTRO DE CADEIA DE CUSTÓDIA: COLETA DE TRIAGEM
========================================================================

1. IDENTIFICAÇÃO
Caso / incidente:                INC-2027-001
Responsável pela coleta:         Daniel

2. EQUIPAMENTO DE ORIGEM
Hostname:                        SRV-WEB01
Sistema operacional:             linux / amd64
Usuário de execução:             root
Privilégio administrativo:       sim
Fuso horário do equipamento:     -03

3. AQUISIÇÃO
Ferramenta:                      pentefino-forense v0.1.0
SHA-256 da ferramenta:           7fdbe07bf488f02ece2c8f13c7c10cea35b23d06347e1102ff28ac865f73680d
Perfil de coleta:                rapido
Início (UTC):                    2027-01-15T12:00:00Z
Fim (UTC):                       2027-01-15T12:00:41Z
Duração:                         41s
Artefatos:                       52 ok, 0 parciais, 0 falhas, 6 indisponíveis, 0 ignorados

4. INTEGRIDADE
SHA-256 de manifesto.json:       cb974c2ccdc863035381f2f972c8e17702bc571214cbb94c3f4ab8e4f0c16f37
Os hashes individuais de cada arquivo estão em SHA256SUMS e em manifesto.json.
O hash do pacote .zip é gravado ao lado dele, em <pacote>.zip.sha256.
Verificação: pentefino verificar <pasta ou .zip>   (ou: sha256sum -c SHA256SUMS)

5. TRANSFERÊNCIAS DE CUSTÓDIA (preencher à mão)
Data/hora | Entregue por | Recebido por | Finalidade | Assinaturas
________________________________________________________________________
```

</details>

## Arquitetura

```text
cmd/pentefino/              interface de linha de comando
internal/collector/       definição dos artefatos e execução da coleta
  ├── collector.go        tipos: Artifact, Profile, fases de volatilidade
  ├── runner.go           executa comandos, exportações e cópias e registra tudo no manifesto
  ├── native.go           coletores nativos: host, processos via /proc, varredura de pastas
  ├── netconn.go          conexões de rede via /proc/net
  ├── ntfs.go             leitor NTFS em modo bruto: MFT, $ATTRIBUTE_LIST, índices, streams
  ├── ntfs_coleta.go      cópia de arquivos e metarquivos pelo leitor NTFS
  ├── vss.go              cópia de sombra temporária para arquivos bloqueados
  ├── definicoes.go       leitura e validação das definições YAML
  └── windows.go          montagem das chamadas ao PowerShell
definicoes/               artefatos em YAML, embutidos no binário
  ├── linux/              um arquivo por fase (1-memoria.yaml ... 6-arquivos.yaml)
  └── windows/
internal/evidence/        integridade e custódia: manifesto, custódia, .zip e verificação
internal/assinatura/      assinatura Ed25519, carimbo do tempo RFC 3161 e assinatura com certificado ICP-Brasil (CAdES, PAdES)
internal/analysis/        análise pós-coleta
  ├── regras_win.go       regras do Windows (processos, persistência, Defender, eventos)
  ├── regras_lnx.go       regras do Linux (/proc, cron, systemd, SUID, SSH, logs)
  ├── padroes.go          padrões de linha de comando maliciosa com técnica ATT&CK
  ├── linha_base.go       inventário de 24 categorias e comparação
  ├── linha_tempo.go      linha do tempo unificada
  ├── ioc.go              IOCs e YARA
  ├── relatorio.go        relatório HTML
  └── anpd.go             rascunho de comunicação à ANPD
```

Cada artefato é **uma definição em YAML** na pasta [`definicoes/`](definicoes/), embutida no binário, com um de sete tipos:

| Tipo | O que faz | Exemplo |
|---|---|---|
| `comando` | Executa um comando e grava a saída | `netstat -ano` |
| `shell` / `powershell` | Executa um script (`sh -c` no Linux, Windows PowerShell 5.1 no Windows), com saída opcional em CSV | lista de tarefas agendadas |
| `exportar` | Executa uma ferramenta que grava o próprio arquivo | `wevtutil epl Security`, `reg save HKLM\SYSTEM` |
| `arquivos` | Copia arquivos por padrão de nome, preservando caminho e data | `/home/*/.bash_history` |
| `nativo` | Coletor escrito em Go | processos lidos de `/proc`, `$MFT` |
| `sombra` | Copia arquivos bloqueados a partir de uma cópia de sombra (VSS) temporária | `Users\*\NTUSER.DAT` |
| `ntfs` | Lê direto do volume NTFS em modo bruto, inclusive metarquivos e streams nomeados | `\$Extend\$UsnJrnl:$J` |

```yaml
artefatos:
  - id: persistencia.ssh
    descricao: authorized_keys e configuração do sshd
    categoria: persistencia
    fase: persistencia
    arquivos: ['/root/.ssh/authorized_keys*', '/home/*/.ssh/authorized_keys*']
```

A equipe pode **acrescentar, substituir ou desativar artefatos sem recompilar**, com uma pasta própria passada em `-definicoes`. Os arquivos usados, com o SHA-256 de cada um, ficam registrados no manifesto e no registro de custódia. O formato completo está em [docs/DEFINICOES.md](docs/DEFINICOES.md).

Os testes automatizados garantem que identificadores e destinos são únicos, que a ordem de volatilidade é respeitada e que a lista de artefatos só muda de propósito: ela é comparada com uma referência em `internal/collector/testdata/`.

O desenho completo, com as decisões de projeto e o plano de validação em laboratório, está em [docs/DESENHO.md](docs/DESENHO.md).

## Aderência às normas

| Requisito | Referência | Como a ferramenta atende |
|---|---|---|
| Coletar na ordem de volatilidade | RFC 3227 (seção 2.1); NIST SP 800-86 (seção 3.1) | Fases fixas de 1 a 6, executadas em sequência |
| Registrar data, hora, responsável e ferramenta | ISO/IEC 27037 | Manifesto e registro de custódia, com horários em UTC e fuso local |
| Preservar a integridade com hash | NIST SP 800-86 (seção 3.1); ISO/IEC 27037 | SHA-256 de cada evidência, do manifesto, do pacote e da ferramenta |
| Minimizar alterações no sistema | ISO/IEC 27037 | Binário único, sem instalação, com gravação em mídia externa |
| Usar ferramentas confiáveis | RFC 3227 (seção 5); NIST SP 800-86 (seção 3.1) | Executáveis só de diretórios do sistema; coletores nativos para processos e rede |
| Documentar o que não pôde ser coletado | NIST SP 800-86 (seção 3.1) | Status `indisponivel`, `ignorado` e `falha` no manifesto |
| Permitir verificação por terceiros | ISO/IEC 27037 (auditabilidade e repetibilidade) | Comando `verificar` e `SHA256SUMS` compatível com `sha256sum -c` |

## Compilar a partir do código

Requer [Go](https://go.dev/dl/) 1.26 ou superior. As dependências externas diretas são cinco: [`gopkg.in/yaml.v3`](https://github.com/go-yaml/yaml) (MIT e Apache 2.0), que lê as definições de artefatos; [`filippo.io/age`](https://github.com/FiloSottile/age) (BSD), que cifra o pacote; [`software.sslmate.com/src/go-pkcs12`](https://github.com/SSLMate/go-pkcs12) (BSD), que abre o certificado A1 da assinatura ICP-Brasil; [`golang.org/x/crypto`](https://pkg.go.dev/golang.org/x/crypto) (BSD), que fornece o SSH do `remoto`; e [`golang.org/x/sys`](https://pkg.go.dev/golang.org/x/sys) (BSD), que dá acesso a chamadas do sistema. As licenças estão no [NOTICE](NOTICE).

```bash
git clone https://github.com/DanielDz21/pentefino-forense.git
cd pentefino-forense

go test ./...          # roda os testes automatizados
./build.sh v1.0.0      # gera dist/ para Windows e Linux (amd64 e arm64), o SBOM e o SHA256SUMS
```

O build é reproduzível: o mesmo commit gera os mesmos binários, byte a byte, em qualquer máquina. Veja [docs/RELEASE.md](docs/RELEASE.md).

A documentação também vira um site estático, sem JavaScript nem nada carregado de fora, que abre direto da pasta:

```bash
go run ./cmd/site -saida site      # depois abra site/index.html
```

### Integração contínua e releases

- **CI** ([ci.yml](.github/workflows/ci.yml)): a cada push, roda os testes e executa uma coleta completa de verdade em Windows e Linux, seguida do `verificar`. O manifesto de cada coleta fica disponível como artefato da execução.
- **Release** ([release.yml](.github/workflows/release.yml)): ao publicar uma release no GitHub (ex.: tag `v0.2.0`), os binários de todas as plataformas são compilados e anexados automaticamente, com o SBOM (CycloneDX) e o `SHA256SUMS` assinado com a chave de release.
- **Site** ([site.yml](.github/workflows/site.yml)): ao publicar uma release, gera o site de documentação e publica no GitHub Pages.
- **Interoperabilidade** ([interoperabilidade.yml](.github/workflows/interoperabilidade.yml)): importa a exportação num Timesketch, num Elasticsearch com o ECS em modo estrito e num OpenSearch, e abre o bodyfile no `mactime`.

Para compilar só para o seu sistema: `go build -o pentefino ./cmd/pentefino`.

## Laboratório de validação

A pasta [`lab/`](lab/) traz um laboratório completo para provar que a coleta revela técnicas reais de ataque:

- **32 cenários inofensivos** que imitam técnicas do MITRE ATT&CK, 18 no Windows e 14 no Linux: chave Run, tarefa agendada, serviço, PowerShell codificado, exclusão no Defender, assinatura WMI, conta administradora nova, cron, systemd, chave SSH, processo com binário apagado, SUID, força bruta, programa executado e apagado, programa com datas adulteradas, cifragem em massa com nota de resgate, envio volumoso pela rede, documento aberto, download pelo navegador, contêiner privilegiado e outros.
- **13 cenários de contêiner**, à parte, em [`lab/conteineres`](lab/conteineres): 5 num Docker isolado e 8 num cluster Kubernetes de um nó (`kind`), com a coleta da máquina limpa antes e conferidor próprio.
- Scripts para **simular** e para **desfazer** cada cenário (`simular.ps1`/`limpar.ps1` e `simular.sh`/`limpar.sh`).
- O [`conferir.py`](lab/conferir.py), que lê uma coleta e mostra quais cenários aparecem e em qual arquivo está a evidência.
- O [roteiro passo a passo](lab/ROTEIRO.md), com o ambiente, os critérios de aceitação e a planilha de métricas.
- O [comparativo](lab/comparativo/LEIAME.md) com UAC, Velociraptor e CyLR nos mesmos cenários; resultado em [docs/COMPARATIVO.md](docs/COMPARATIVO.md).

O workflow [`laboratorio.yml`](.github/workflows/laboratorio.yml) executa o roteiro inteiro em Windows Server e Ubuntu reais a cada mudança no código. Resultado atual:

| Sistema | Cenários detectados | Falsos positivos na linha de base |
|---|---|---|
| Windows Server (GitHub Actions) | **15 de 15** (100%) | 0 |
| Ubuntu (GitHub Actions) | **13 de 13** (100%) | 0 |

## Limitações conhecidas

- **A captura de RAM usa ferramenta externa**: [WinPmem](https://github.com/Velocidex/WinPmem) ou [AVML](https://github.com/microsoft/avml), colocada ao lado do executável (`-memoria auto`). Ela não é embutida para manter o binário pequeno e sem drivers.
- O SRUM depende do serviço de cópias de sombra (VSS) do Windows, e a cópia criada é removida ao final.
- O leitor de SQLite não lê tabelas `WITHOUT ROWID` nem recupera registros apagados; para o histórico de navegadores isso não faz falta. Safari e o histórico do Internet Explorer não são lidos.
- O auditd só registra execuções se houver regra de auditoria para `execve`; sem ela, o log traz apenas autenticações e mudanças de conta.
- As regras Sigma com agregação (`count`, `near`) e as categorias que dependem de telemetria não coletada (ex.: `file_access`) não são aplicadas. Sem o Sysmon instalado, a maioria das regras de processo depende do evento 4688 com linha de comando ativada.
- A análise automática é heurística: pode ter falsos positivos e falsos negativos. Ela prioriza a investigação, não a substitui.
- A coleta no Windows usa o Windows PowerShell 5.1, presente desde o Windows 10 e o Server 2016.
- Como toda coleta *live*, a ferramenta roda sobre um sistema possivelmente comprometido. Um rootkit de kernel pode esconder processos e conexões de qualquer coletor que rode em modo usuário.
- A cada alteração, a [CI](.github/workflows/ci.yml) executa a coleta completa num Windows Server e num Ubuntu reais (GitHub Actions) e confere a integridade do resultado. Os cenários de ataque simulados também rodam automaticamente, como descrito em [Laboratório de validação](#laboratório-de-validação).

## Próximos passos

O plano completo até a v1.0.0, com o estado de cada entrega, está em [docs/PLANO.md](docs/PLANO.md).

- [x] Cenários de ataque simulados com conferência automática (Windows Server e Ubuntu, via GitHub Actions)
- [ ] Validação em VMs de usuário (Windows 10/11) e Rocky Linux, seguindo o [roteiro](lab/ROTEIRO.md)
- [x] Captura de memória RAM integrada (AVML/WinPmem)
- [x] Leitor NTFS próprio com `$ATTRIBUTE_LIST`: `$MFT`, `$UsnJrnl:$J` e `$LogFile` em modo bruto
- [x] `Amcache.hve`, `NTUSER.DAT`, `UsrClass.dat` e SRUM via cópia de sombra
- [x] Relatório HTML de triagem com achados, ATT&CK, linha do tempo e comparação com a linha de base
- [x] Rascunho de comunicação à ANPD (Res. CD/ANPD 15/2024)
- [x] Assinatura do pacote e carimbo do tempo RFC 3161
- [ ] Análise da imagem de memória (integração com Volatility 3)
- [x] Leitores nativos de EVTX, Prefetch, Amcache, Shimcache, BAM e UserAssist, conferidos contra as ferramentas de Eric Zimmerman
- [x] Regras Sigma (SigmaHQ) sobre os logs de eventos
- [x] Diário USN, atalhos e Jump Lists na linha do tempo; árvore de diretórios pela `$MFT`
- [x] Histórico e downloads de Chrome, Edge, Brave e Firefox (leitor próprio de SQLite)
- [x] Linux: wtmp/btmp, auditd, bodyfile para o `mactime` e inventário do Docker
- [x] Contêineres e Kubernetes: Docker, Podman, containerd e CRI-O, camada gravável, fuga do isolamento, pods estáticos, kubelet e log de auditoria do servidor da API
- [x] Definições de artefatos em YAML, personalizáveis pela equipe sem recompilar
- [x] Exportação para Timesketch, Elastic (ECS), log2timeline e `mactime`
- [x] Relatório técnico em PDF pelas fases do NIST SP 800-86
- [x] Build reproduzível, SBOM e `SHA256SUMS` assinado nas releases
- [ ] Assinatura de código do executável (Authenticode)

## Contexto acadêmico

Este projeto nasceu como prova de conceito do **Projeto de Aplicação** da pós-graduação em **Segurança da Informação** da **PUC-Campinas**. O trabalho propõe a padronização da triagem forense em endpoints de uma organização, com base na NIST SP 800-86 e na ISO/IEC 27037. Esta ferramenta é a parte prática da proposta: ela automatiza a coleta descrita no procedimento e é validada em ambiente de laboratório.

## Licença

Distribuído sob a [Licença Apache 2.0](LICENSE). Veja também [NOTICE](NOTICE), o [guia de contribuição](CONTRIBUTING.md), a [política de segurança](SECURITY.md) e o [histórico de mudanças](CHANGELOG.md).

## Referências

- KENT, K. et al. **NIST SP 800-86**: Guide to Integrating Forensic Techniques into Incident Response. NIST, 2006.
- ISO/IEC. **ISO/IEC 27037:2012**: Guidelines for identification, collection, acquisition and preservation of digital evidence.
- BREZINSKI, D.; KILLALEA, T. **RFC 3227**: Guidelines for Evidence Collection and Archiving. IETF, 2002.
- NIST. **SP 800-61 Rev. 3**: Incident Response Recommendations and Considerations for Cybersecurity Risk Management. 2025.
- MITRE. **ATT&CK®**: https://attack.mitre.org/

---

<div align="center">
<sub>Desenvolvido por <a href="https://github.com/DanielDz21">Daniel</a> · Segurança da Informação · PUC-Campinas</sub>
</div>
