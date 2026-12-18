# Plano de evolução até a v1.0.0 (dez/2026 a fev/2027)

Plano aprovado em 2026-12-09. Meta: em 9/2/2027 publicar a v1.0.0, um coletor
que interpreta os principais vestígios do Windows e do Linux, roda em dezenas
de máquinas de uma vez e entrega resultados que Timesketch, Elastic e Splunk
leem.

Meta prática: um analista de resposta a incidentes, numa empresa sem
Velociraptor implantado, usa a ferramenta sozinho para triar um incidente de
ransomware ou vazamento de dados em 30 máquinas e chega a uma lista priorizada
de hosts e a uma linha do tempo em menos de uma hora.

Posicionamento: Velociraptor é o mais completo, mas exige servidor e curva de
aprendizado; KAPE é só Windows e tem licença restrita para uso comercial; UAC é
só Unix. O espaço desta ferramenta é o binário único, Windows e Linux, em
português, com prova jurídica forte (assinatura, carimbo do tempo, cadeia de
custódia) e análise embutida, para a equipe pequena.

## Princípios

1. **Correção antes de quantidade.** Todo leitor novo é conferido contra uma
   ferramenta de referência (Eric Zimmerman no Windows, Plaso na linha do
   tempo). Divergência é defeito.
2. **Artefatos em arquivo, não no código** (`definicoes/`).
3. **O pacote de evidência é o centro.** Toda análise lê o pacote selado, nunca
   a máquina viva, para o resultado ser reproduzível por outro perito.
4. **Dependências poucas e auditadas**, versão fixada e govulncheck na CI.
5. **Cada fase termina numa release utilizável.** Se o prazo apertar, corta-se o
   fim da fila (Fase 4), não a qualidade das fases anteriores.

Prioridades: **P1** entra de qualquer jeito na v1.0; **P2** entra se a fase
andar no ritmo; **P3** vai para depois da v1.0 se faltar tempo.

Legenda de estado: **feito** · **falta VM** (feito, falta validação em VM do mantenedor) · **a fazer**

## Fase 1: Base sólida (9/12 a 22/12, v0.3.0) — publicada em 2026-12-10

| Entrega | Prior. | Pronto quando | Estado |
|---|---|---|---|
| Artefatos em arquivos de definição (embutidos e personalizáveis por pasta externa) | P1 | Coleta na CI gera os mesmos arquivos antes e depois; artefato novo sem recompilar | feito |
| NTFS bruto completo: $ATTRIBUTE_LIST e arquivos bloqueados (NTUSER.DAT, UsrClass.dat, Amcache.hve, $UsnJrnl:$J, $LogFile, SRUDB.dat) | P1 | Hash de cada arquivo extraído de disco fragmentado bate com o FTK Imager; fuzzing sem pânico | falta VM (fuzzing e teste de fragmentação na CI ok; falta conferir com FTK Imager em VM) |
| Captura de RAM validada com AVML e WinPmem | P1 | Volatility 3 lista processos das imagens | feito (memoria.yml na CI) |
| LICENSE (Apache 2.0), SECURITY.md, CONTRIBUTING.md, CHANGELOG.md | P1 | Licença aplicada | feito |
| Limites por artefato e modo silencioso (GPO/Intune) | P2 | Coleta com limite não trava em pasta de 50 GB e registra o corte | feito |
| govulncheck e regressão com pacotes de referência na CI | P2 | CI falha se a saída de referência mudar | feito |

## Fase 2: Análise profunda (23/12 a 12/1, v0.4.0) — publicada em 2026-12-10

| Entrega | Prior. | Pronto quando | Estado |
|---|---|---|---|
| Leitor nativo de EVTX | P1 | Eventos e campos batem com o EvtxECmd | feito (conferencia.yml) |
| Registro: Shimcache, Amcache, UserAssist, BAM, serviços, Run, USB | P1 | Confere com RECmd, AppCompatCacheParser e AmcacheParser | feito (Shimcache e Amcache na CI; demais com hives de teste) |
| Prefetch, inclusive o comprimido do Win10/11 | P1 | Nomes, contagem e 8 últimas datas batem com o PECmd | feito (arquivos de teste do PECmd; runner da CI não grava Prefetch) |
| Motor Sigma com regras do SigmaHQ (DRL 1.1, com atribuição) | P1 | Cada um dos 11 cenários Windows do lab dispara ao menos uma regra; VM limpa sem alerta alto | falta VM (2.080 regras carregadas; falta rodar o lab/ numa VM com Sigma ligado) |
| Nota de risco e linha do tempo interativa no HTML | P1 | VM atacada pontua acima da limpa; linha do tempo abre com 100 mil eventos | feito (VM em 14/12; o limite de 20 mil eventos caiu no relatório interativo, conferido no navegador com 100 mil) |
| $UsnJrnl, LNK e Jump Lists na linha do tempo | P2 | Arquivo criado e apagado aparece com as duas datas | feito (cenários W12 e W13; conferência com MFTECmd, LECmd e JLECmd na CI) |
| Histórico de Chrome, Edge e Firefox | P2 | Download do cenário aparece com URL e data | feito (leitor próprio de SQLite, sem dependência nova; cenários W14 e L10) |
| Linux: auditd, wtmp, bodyfile de diretórios de sistema, inventário Docker | P2 | 9 cenários Linux detectados e bodyfile abre no mactime | feito (cenários L11 e L12; `mactime` e `ausearch` no `laboratorio.yml`) |

## Fase 3: Uso em escala (13/1 a 26/1, v0.5.0)

| Entrega | Prior. | Pronto quando | Estado |
|---|---|---|---|
| Perfis por cenário: ransomware, vazamento, conta comprometida, servidor web invadido, só voláteis | P1 | Cada perfil documenta as perguntas que responde e passa nos cenários do lab | feito (docs/PERFIS.md; conferido por perfil no `laboratorio.yml`) |
| Pacote criptografado com a chave pública da equipe + subcomando `decifrar` | P1 | Sem a chave privada não abre; decifrado, o `verificar` dá íntegro | feito (formato age; provado na CI, inclusive abrindo com a ferramenta `age`) |
| Envio por HTTPS para URL pré-assinada (S3, MinIO, Azure Blob, GCS) ou pasta de rede, com retentativa e conferência de hash | P1 | Envio ao MinIO sobrevive a queda de rede e o hash no destino confere | falta VM (provado na CI com URL pré-assinada num servidor S3 compatível, o SeaweedFS, derrubado durante o envio; o MinIO deixou de distribuir binários e imagens da edição comunitária, então falta só o teste no MinIO do mantenedor, se ele ainda for usado) |
| `pentefino remoto`: lista de máquinas via SSH (Linux) e WinRM (Windows), em paralelo, registrando na custódia quem disparou | P1 | 5 máquinas num comando, sem sobrar binário nelas | feito (CI: 5 máquinas Linux por SSH e um Windows Server por WinRM; falta repetir em VMs do mantenedor) |
| `pentefino consolidar`: ranking por risco, raridade (o que aparece em 1 de N máquinas), IOC por máquina | P1 | Entre 5 máquinas, a atacada aparece em primeiro e suas persistências como raras | feito (CI: 5 máquinas Linux, uma com os cenários do laboratório; as outras quatro com risco 0 e nenhum item raro) |
| Guia de disparo por GPO, Intune, Ansible e PsExec | P2 | Testado em pelo menos um | feito (docs/DISPARO.md; o playbook Ansible roda na CI em 5 máquinas; PsExec, GPO e Intune são receitas a validar no ambiente do mantenedor) |
| Envio por SFTP | P3 | Mesmo critério do HTTPS | a fazer |

## Fase 4: Interoperabilidade e lançamento (27/1 a 9/2, v1.0.0)

| Entrega | Prior. | Pronto quando | Estado |
|---|---|---|---|
| Exportação Timesketch (JSONL), ECS (NDJSON para Elastic/OpenSearch/Wazuh), CSV de super linha do tempo e bodyfile | P1 | Importação real no Timesketch e no Elastic em contêiner, sem erro de campo | feito (`interoperabilidade.yml`: Timesketch, Elasticsearch com ECS estrito e OpenSearch; bodyfile da `$MFT` conferido com o MFTECmd) |
| Relatório para laudo em PDF, pelas fases do NIST SP 800-86, com anexo de hashes | P1 | Revisão do mantenedor aprova | falta VM (`relatorio_tecnico.pdf` gerado em toda análise; falta a revisão do mantenedor) |
| SBOM, checksums assinados, build reproduzível | P1 | Dois builds do mesmo commit geram o mesmo hash; SBOM na release | falta VM (CI compara dois builds no Linux e no Windows; SBOM e assinatura no `release.yml`; chave de release criada e publicada em `docs/chave_release_publica.pem`; a primeira release assinada confirma o caminho completo) |
| Documentação de produto: README PT e EN, início rápido em 5 min, playbooks por cenário, guia de definições | P1 | Pessoa de fora faz coleta e lê relatório só com o início rápido | falta VM (README PT e EN, INICIO_RAPIDO, PLAYBOOKS, DEFINICOES; falta o teste com uma pessoa de fora) |
| Repositório público, release v1.0.0 e divulgação | P1 | Decisão do mantenedor | a fazer |
| Site de documentação (GitHub Pages) | P3 | Só depois de público | gerador feito (`cmd/site`); vai ao ar com a v1.0.0 |

### Quatro frentes a mais na v1.0.0 (decididas em 2026-12-11)

Para servir a quem não usa terminal e a quem faz análise funda. Um PR por
frente, empilhados sobre o da Fase 4:

| Frente | Para quem | Estado |
|---|---|---|
| Assistente de duplo clique (`pentefino` sem argumentos) | leigo | PR #7; falta o mantenedor testar o duplo clique com UAC numa VM |
| História do incidente e "o que fazer agora" no relatório | leigo | PR #8 |
| Regras de achado da equipe em YAML (`-regras`) | avançado | PR #9 |
| Central automática (`pentefino central`) | os dois | PR #12; falta o mantenedor testar com webhook real (Teams/Slack), atrás do proxy da empresa e com coletor Windows enviando |
| Exceções da equipe, hashes conhecidos e reputação por hash | os dois | PR #11; falta o mantenedor fazer uma consulta real ao VirusTotal/MalwareBazaar com a chave dele |
| Disco montado (`-raiz`) e pacote de amostras (`-amostras`) | avançado | PR #10; falta o mantenedor repetir com um disco real de máquina desligada (Windows e Linux) |
| Datas adulteradas: `$STANDARD_INFORMATION` x `$FILE_NAME` na `$MFT` | os dois | leitor conferido com o `ntfsinfo` do ntfs-3g; falta a CI rodar o cenário W16 e a conferência com o MFTECmd num Windows |
| Alcance da cifragem (ransomware) medido no diário USN, no relatório e no rascunho da ANPD | os dois | provado com diários montados nos testes; falta a CI rodar o cenário W17 num Windows e confirmar zero alerta na máquina limpa |
| Uso de rede por programa (leitor ESE e SRUM), achados de envio e volume no rascunho da ANPD | os dois | leitor conferido com a dissect.esedb num `SRUDB.dat` de Windows 10 e com o SrumECmd num de Windows 11 (45 amostras de aplicativo; em 14/12, depois de corrigido o leitor, que recusava esse banco); falta conferir amostras de rede com o SrumECmd, exercitar o cenário W18 em VM e medir os falsos positivos das regras numa máquina de uso real |
| Mapa do incidente no `consolidar`: acessos entre máquinas (`acessos.csv`), desenho, contas em várias máquinas e linha do tempo única | os dois | provado no Linux com 5 máquinas de laboratório e dois saltos por SSH (`lab/remoto/saltar.sh`); o lado Windows (4624, 4625, 4648, sessões de terminal) só tem teste com eventos montados, falta conferir a ordem dos campos numa coleta real |
| Assinatura com certificado ICP-Brasil A1: CAdES no pacote (`.p7s`), PAdES no relatório técnico, carimbo embutido, `verificar` com cadeia | os dois | assinatura aceita pelo `openssl cms -verify` e pelo `pdfsig`, estrutura do PDF aprovada pelo `qpdf`, com cadeia de teste; falta o mantenedor assinar com um e-CPF A1 real e validar no validar.iti.gov.br; política AD-RB declarada e raízes v5 e v10 embutidas (as demais só com `-raizes`) |
| Leitura própria da memória RAM do Linux (experimental): LiME, BTF e kallsyms, processos, regiões, processo escondido | os dois | leitor conferido com o `/proc` de máquinas de laboratório nos kernels 5.15, 6.8 (4 e 5 níveis de paginação) e 7.0, e comparado com o Volatility 3 nos três em 17/12 (processos, hora de início, módulos, regiões, soquetes, região injetada e YARA por processo; no 7.0 o Volatility não informa a hora de início, e a imagem de 5 níveis ele não lê, só a varredura física dele confere os processos); falta ler uma imagem do AVML de máquina real (passo novo no `memoria.yml`, depende da CI) |
| Leitura própria da memória RAM do Windows (experimental): perfil de símbolos tirado do PDB (`pentefino simbolos`), lista de processos, varredura atrás de processo tirado da lista, VADs | os dois | conferido com a lista de processos do próprio Windows numa máquina de laboratório (Server 2022, 10.0.20348.587); Windows 10 22H2 e 11 24H2 conferidos em 14/12; falta ler uma imagem do WinPmem de máquina real (passo novo no `memoria.yml`, depende da CI) e comparar com o Volatility 3 |

### Caminho até a v1.0.0 (decidido em 2026-12-14)

As frentes acima entraram na `main` em 14/12 (PRs #9 a #21). O que falta, na
ordem, um PR por entrega sobre a `main`. A CI segue parada: a prova é local, em
contêineres e em máquinas virtuais Windows criadas na máquina de
desenvolvimento, e cada PR diz o que não foi provado.

| Etapa | Entrega | Pronto quando | Estado |
|---|---|---|---|
| 1. Fechar e provar | Memória RAM no Windows 10 e 11 | Perfil embutido de cada um, conferido com a lista de processos do próprio Windows | feito em 14/12 (Windows 10 22H2: 73 processos, 0 diferentes; Windows 11 24H2: 128 processos, 0 diferentes; em máquina virtual, sem VBS) |
| 1 | Roteiro do laboratório Windows em máquina virtual | 18 cenários detectados, máquina limpa sem alerta alto, leitores conferidos com as ferramentas do Eric Zimmerman | feito em parte em 14/12 (`lab/vm`): Windows 10 e 11 com máquina limpa sem alerta alto e 15 de 18 cenários (W10, W14 e W18 não acontecem na máquina sem rede); conferência com as ferramentas do Eric Zimmerman feita em 14/12 nos dois sistemas, onze comparações iguais, com um defeito achado e corrigido (SRUM do Windows 11) |
| 1 | Testes do Go rodando dentro do Windows | `go test ./...` passa na máquina virtual | feito em 14/12: `go vet` e `go test ./...` passam no Windows 10 e no 11 (26 pacotes) |
| 2. Experiência de uso | Relatório interativo (busca, filtros, linha do tempo com 100 mil eventos) | Um arquivo só, offline, sem biblioteca, legível sem JavaScript | feito em 14/12: busca e filtros nos achados, linha do tempo inteira (100 mil eventos conferidos no navegador, 11 MB), intervalo e aproximação; sem JavaScript a linha do tempo não aparece, só os achados e as tabelas |
| 2 | Central com casos (estado, responsável, anotações, mapa e linha do tempo por caso) | Sem banco externo; anotação nunca altera evidência | feito em 14/12: casos no índice, página por caso, consolidado do caso, registros em `casos.jsonl` e token de leitura; conferido no navegador (formulários, token de leitura e pedido forjado de outra página) |
| 2 | Explicação por IA, opcional (`pentefino explicar`) | Modelo local por padrão; nomes trocados por apelidos antes de qualquer envio; nunca na coleta | feito em 15/12: `internal/parecer`, resumo com apelidos e conferência antes do envio, Ollama local e API da Anthropic por HTTP; conferido com servidores de teste, fuzzing da troca e um modelo local de verdade; a API real não foi chamada |
| 2 | Contenção guiada (`pentefino conter`) | Só depois do pacote selado; ações reversíveis e registradas, com o desfazer provado no laboratório | feito em 15/12: `internal/contencao` (isolar a rede, bloquear conta local, suspender processo), registro encadeado ao lado do pacote, `-desfazer` e `-estado`; provado em Linux (espaço de rede separado e contêiner) e em Windows 10 e 11 (máquina virtual), com o desfazer; sem prova: entrada vinda de outra máquina no Windows, conta de domínio, sessão SSH real |
| 3. Capacidades novas | Memória mais funda: rede e módulos do kernel na memória, YARA nos processos, trecho injetado como amostra | Conferido com o sistema vivo e com o Volatility 3 | em parte, em 15/12: no Linux, módulos do kernel (com o que se esconde da lista), soquetes por processo, YARA por processo e trecho injetado copiado para a análise e para o pacote de amostras; conferido com o `/proc` da própria máquina em quatro kernels. Em 16/12, o mesmo no Windows: módulos do kernel (com o que foi tirado da lista e o que a relação da coleta não mostra), YARA por processo e trecho injetado; conferido com o que o próprio Windows informa no Server 2022, no Windows 10 e no 11, e comparado com o Volatility 3 nas três imagens (processos, módulos e regiões sem diferença). Em 17/12, a mesma comparação no Linux, com as imagens refeitas em kernels que têm pacote de depuração publicado (5.15.0-204, 6.8.0-149, 7.0.0-44): processos, hora de início, módulos, regiões, soquetes e YARA por processo sem diferença (a hora de início fica sem comparação no 7.0, onde o Volatility não a informa); a imagem com paginação de 5 níveis o Volatility 2.28.2 não lê, e só a varredura física dele pôde ser comparada (64 processos vivos, iguais); no 7.0 os plugins de módulos do Volatility 2.28.2 só rodam com um remendo de uma linha, aplicado e registrado por `lab/memoria/volatility.sh` |
| 3 | Contêineres e Kubernetes | Cenários em Docker e `kind` detectados, nó limpo sem alerta alto | feito em 16/12: isolamento dos processos, camada gravável, inventário de Docker, Podman e `crictl`, pods estáticos, kubelet e log de auditoria; regras `lnx.conteiner.*` e `lnx.k8s.*`; perfil `conteineres`; 5 cenários num Docker isolado e 8 num cluster `kind`, máquina limpa sem alerta alto (`lab/conteineres`). Sem prova: Podman, CRI-O, k3s, rke2, cgroup v1 e cluster gerenciado (onde a auditoria fica no provedor) |
| 3 | Nuvem e identidade: AWS CloudTrail, Microsoft 365/Entra ID, Google Workspace | Conta de nuvem aparece no mapa do incidente; AWS provada com conta de teste, as outras com amostras públicas | fora da v1.0.0 por decisão do mantenedor em 16/12; nada foi escrito |
| 4. Lançamento | Comparativo medido com KAPE, Velociraptor, UAC e CyLR | Mesmos cenários, método e limites publicados em docs/COMPARATIVO.md | feito em 16/12, sem o KAPE: UAC 3.5.0, Velociraptor 0.77.4 e CyLR 2.2.0 nos cenários do laboratório, três rodadas cada, num contêiner Ubuntu 24.04 (11 cenários) e numa máquina virtual com Windows 10 (16 cenários); roteiros em `lab/comparativo`. Coletados: Linux, Pente-fino completo 11, UAC `full` 10; Windows, Pente-fino completo e Velociraptor 15, CyLR 14. No Windows, perfil completo em 54 s (47 s com `-direto-no-zip`), CyLR em 40 s e Velociraptor em 32 s; os 408 s da primeira medição vinham do volume de saída da máquina virtual, ligado como USB 1.1, e a bateria foi refeita com USB 3. Dali saiu a opção `-direto-no-zip`, para destino lento. Falta: o KAPE (o download pede aceite de licença, fica com o mantenedor), Windows 11 e uma máquina Linux com systemd |
| 4 | Pacotes de instalação (.deb, .rpm, winget, Scoop, Homebrew, imagem da central) | Cobertos pelo `SHA256SUMS` assinado e pelo SBOM | feito em 16/12: `cmd/pacotes`, chamado pelo `build.sh`, escreve tudo sem ferramenta externa e de forma reproduzível (dois builds em pastas diferentes, somas idênticas). Provado com `lab/pacotes/conferir.sh`: `.deb` num Ubuntu 24.04 e `.rpm` num Rocky Linux 9 (instalar, executar, verificar, remover) e imagem da central carregada e executada no Docker. Sem prova: instalação em arm64; manifestos do winget, do Scoop e do Homebrew nas ferramentas de verdade, e a publicação neles, que é do mantenedor |
| 4 | Site de documentação gerado do repositório (`cmd/site`) | Conferido localmente; vai ao ar no dia da release | feito em 16/12: 22 páginas feitas do README e de `docs/`, com conversor de Markdown próprio e a identidade do relatório, sem JavaScript nem recurso de fora; os testes conferem links, âncoras e que nada vem de fora; conferido num navegador. Só o README tem versão em inglês. Sem prova: o workflow `site.yml` e o GitHub Pages, que só rodam com o repositório público |
| 4 | Três artigos técnicos (memória sem pacote de símbolos, ICP-Brasil em evidência digital, um coletor do zero) | Prontos em `docs/artigos` para publicar depois da v1.0.0 | em andamento: rascunho de "Um coletor do zero" em `docs/artigos/coletor-do-zero.md` (18/12), aguardando revisão do mantenedor |

Ponto de controle em 11/01: se as etapas 1 e 2 não estiverem na `main`, o
mantenedor escolhe o que da etapa 3 cede.

## Depois da v1.0

macOS (Unified Logs, LaunchAgents, quarentena); publicar as definições como
artefatos do Velociraptor; certificado A3 (token) na assinatura; envio por
SFTP.

## Riscos

| Risco | Resposta |
|---|---|
| Leitores binários atrasarem | P2 de navegador e $UsnJrnl descem para a Fase 4 |
| VMs do mantenedor indisponíveis | Tudo que roda no GitHub Actions é provado lá primeiro; a VM confirma depois |
| Entrega da disciplina em fevereiro competir pelo tempo | Fase 4 encolhe; lançamento público pode ir para depois |
| Excesso de falso positivo (Sigma/IOC) | VM limpa como controle em todo teste; meta de zero alerta alto nela |
| Biblioteca externa vulnerável | govulncheck na CI e versões fixadas |

## Como saber que deu certo em 9/2

- Os 20 cenários do laboratório são detectados, e a máquina limpa não gera alerta alto.
- Prefetch, Amcache, Shimcache e EVTX batem com as ferramentas de Eric Zimmerman.
- 5 máquinas coletadas num comando, com a atacada em primeiro no consolidado, em menos de 30 minutos.
- Pacote importado no Timesketch e no Elastic sem ajuste manual.
- Uma pessoa de fora usa a ferramenta só com o início rápido.
- O Projeto de Aplicação cita apenas capacidades já liberadas.
