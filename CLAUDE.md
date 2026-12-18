# CLAUDE.md

Contexto para quem (pessoa ou Claude Code) continuar o desenvolvimento. Leia
também [docs/PLANO.md](docs/PLANO.md), que tem o plano até a v1.0.0 com o estado
de cada entrega.

## O que é

`pentefino-forense` é um coletor e analisador de triagem forense para endpoints
Windows e Linux: binário único em Go, sem instalação, que coleta por ordem de
volatilidade, sela o pacote (SHA-256, manifesto, cadeia de custódia, assinatura
Ed25519, carimbo do tempo RFC 3161) e analisa o pacote (EVTX, Prefetch,
registro, regras Sigma, IOC/YARA, MITRE ATT&CK, nota de risco, relatório HTML,
rascunho de comunicado à ANPD).

Objetivo: ferramenta de uso profissional real, não só trabalho acadêmico. Meta:
**v1.0.0 pública em 2027-02-09** (ver plano). Nasceu como prova de conceito do
Projeto de Aplicação do MBA em Segurança da Informação do mantenedor (seção no
fim deste arquivo).

## Decisões do mantenedor (seguir sempre)

- **Commits sem a linha `Co-Authored-By`.** Nenhum commit leva esse trailer.
- **Documentação sem emojis** e em linguagem direta, inclusive o README.
- **Tudo em português:** mensagens da ferramenta, documentação, nomes de
  arquivos da coleta, mensagens de commit, nomes de identificadores novos.
- **Licença Apache 2.0.** Dependência externa nova é permitida "com equilíbrio":
  só quando poupa muito trabalho, licença compatível, projeto mantido, versão
  fixada, registrada no [NOTICE](NOTICE). Hoje são `gopkg.in/yaml.v3`, `filippo.io/age` (cifragem do pacote; traz
  `golang.org/x/crypto` e `x/sys`) e `software.sslmate.com/src/go-pkcs12`
  (abre o certificado A1 da assinatura ICP-Brasil).
  O SSH do `remoto` vem do `golang.org/x/crypto/ssh` (exige Go 1.26); o WinRM e
  o SQLite são implementações próprias.
- **Repositório privado.** Não tornar público sem o mantenedor decidir (é a
  última etapa da Fase 4).
- **Releases e tags são publicadas pelo mantenedor** pela interface do GitHub;
  o workflow `release.yml` compila e anexa os binários. Ao fechar uma fase,
  atualizar o CHANGELOG e pedir a release.
- Trabalho novo em branch e PR; a `main` fica sempre verde.

## Comandos

```sh
go build -o pentefino ./cmd/pentefino   # binário local
./build.sh v1.0.0                   # binários de release em dist/ + SBOM + SHA256SUMS (build reproduzível)
gofmt -l .                          # precisa sair vazio (a CI confere)
go vet ./...
go test ./...
go test ./internal/collector -run Referencia -atualizar   # depois de mudar definicoes/
go test ./internal/artefatos/evtx -fuzz FuzzChunk -fuzztime 60s   # fuzzing dos leitores
```

Subcomandos: `assistente` (o que abre com duplo clique, sem argumentos; `cmd/pentefino/assistente*.go`), `coletar`, `verificar`, `listar` (`-so windows -markdown` gera a
tabela de docs/DESENHO.md), `analisar`, `interpretar` (artefato solto para
JSON lines), `exportar`, `explicar`, `conter`, `chaves`, `assinar`, `decifrar`, `enviar`, `remoto`, `consolidar`, `central`, `regras`, `excecoes`, `hashes`, `simbolos`, `definicoes`, `perfis`, `versao`.

## Mapa do código

| Caminho | Papel |
|---|---|
| `cmd/pentefino/` | CLI (`main.go`, `interpretar.go`) |
| `definicoes/perfis.yaml` | Perfis de coleta por cenário (ransomware, vazamento, conta-comprometida, servidor-web, conteineres, volateis), com perguntas e cenários do lab; `internal/collector/perfis.go`; docs/PERFIS.md é gerado por `pentefino perfis -markdown` |
| `definicoes/{windows,linux}/N-fase.yaml` | Artefatos coletados, um arquivo por fase de volatilidade; embutidos no binário (`embed.go`), sobrescrevíveis com `-definicoes`. Formato em docs/DEFINICOES.md |
| `internal/collector/` | Execução da coleta, leitor NTFS bruto (`ntfs*.go`), VSS, limites |
| `internal/evidence/` | Manifesto, hashes, cadeia de custódia, pacote .zip. `Empacotador` (`archive.go`) monta o zip aos poucos; com `coletar -direto-no-zip` o `Runner.Pacote` grava cada artefato direto nele, sem a pasta aberta (o que uma ferramenta externa grava passa pela pasta e é apagado em seguida) |
| `internal/assinatura/` | Ed25519 e carimbo do tempo RFC 3161; `icp.go`: assinatura CMS no perfil CAdES-BES com certificado A1 (`.pfx`, aberto com o `go-pkcs12`) e a conferência dela, com ASN.1 montado à mão; `icp_pdf.go` liga ao `internal/pdf/assinar.go` (PAdES por atualização incremental). Raízes confiáveis embutidas em `raizes/` (AC Raiz v5 e v10; cada uma com origem e hash no LEIAME de lá, que também registra os hashes das políticas AD-RB usadas em `politicaCAdES` e `politicaPAdES`; raiz nova só entra com o hash conferido em duas fontes). Referências: `openssl cms -verify`, `pdfsig` e `qpdf`, chamados nos testes quando instalados |
| `internal/remoto/` | `pentefino remoto`: disparo por SSH (`ssh.go`) e WinRM (`winrm.go`, `ntlm.go`), comandos por sistema (`plataforma.go`), orquestração e relatório (`remoto.go`); máquinas de laboratório em `lab/remoto/` |
| `internal/envio/` | Envio do pacote por PUT em URL pré-assinada ou cópia para pasta de rede, com retentativa, conferência e recibo (`coletar -enviar`, `enviar`) |
| `internal/cifra/` | Pacote cifrado no formato age (`coletar -cifrar`, `decifrar`, `chaves -cifragem`) |
| `internal/artefatos/evtx/` | Leitor EVTX próprio (BinXML) |
| `internal/artefatos/prefetch/` | Prefetch v17 a v31, incluindo MAM/LZXPRESS Huffman |
| `internal/artefatos/registro/` | Leitor regf com replay de .LOG1/.LOG2; Shimcache, Amcache, UserAssist, BAM, serviços, autoexecução, USB |
| `internal/artefatos/usn/`, `mft/` | Diário USN (`$UsnJrnl:$J`); `$MFT`: árvore de diretórios, datas (as do `$STANDARD_INFORMATION` e as do `$FILE_NAME`, base da regra de datas adulteradas em `internal/analysis/datas_win.go`) e tamanho, juntando nome longo e conteúdo de registros de extensão |
| `internal/artefatos/ese/`, `srum/` | Leitor próprio de bancos ESE (páginas, árvores B+, catálogo, colunas fixas, variáveis e marcadas, valores longos, compactação de 7 bits; não aplica os logs de transação nem expande LZXPRESS) e, sobre ele, o SRUM (`SRUDB.dat`): uso de rede e de disco por programa. Conferido com a dissect.esedb pelo `lab/conferir_ese.py`. A análise fica em `internal/analysis/srum_win.go` (`uso_de_rede.csv`, seção no relatório, achados `win.srum.*`) |
| `internal/artefatos/memoria/` (Windows) | `pdb.go` lê o PDB do kernel e extrai o `PerfilWindows` (três símbolos e 31 campos); `perfis/` tem os perfis embutidos (um por compilação do kernel, só depois de conferido com imagem real; LEIAME lá); `windows.go` faz a varredura (tabelas de páginas, identificação do PDB), localiza o kernel, lê a lista de processos, os VADs e varre atrás de processo fora da lista. `cmd/pentefino/simbolos.go` é o `pentefino simbolos` (único passo da análise que usa a rede; só envia a identificação do kernel). `windows_modulos.go` lê os módulos do kernel (lista `PsLoadedModuleList` e varredura da memória física; registro fora da lista só conta como escondido se o módulo ainda estiver carregado) e `LerRegiao` copia o conteúdo de uma região. Regras em `internal/analysis/memoria_win.go` e `memoria_fundo_win.go` (módulos, extração do trecho injetado, despejo para o YARA). A relação de módulos da coleta viva vem do coletor nativo `modulos_kernel` (`internal/collector/modulos_kernel*.go`). As imagens de teste se refazem com `lab/vm/tarefas/memoria.cmd` (`MEMORIA=1`); leitura nova entra em `conferirFundoWindows` e os três recortes de `testdata/` são regravados. Instalação da máquina em `lab/memoria/windows` |
| `internal/artefatos/memoria/` | Leitura própria da imagem de memória do Linux (experimental, x86-64): LiME (`lime.go`), BTF (`btf.go`), kallsyms, e em `linux.go` a localização do kernel, a tradução de endereços (4 e 5 níveis), a lista de processos, as regiões (árvore maple ou lista antiga) e os caminhos de arquivo. Os testes usam recortes de imagens reais (`testdata/`, gerados por `gerar_test.go` a partir de `lab/memoria/gerar.sh`). `linux_modulos.go` lê os módulos do kernel por dois caminhos (lista `modules` e objetos de `/sys/module`; quem está só no segundo se escondeu), `linux_rede.go` lê os soquetes da tabela de arquivos de cada processo, e `LerRegiao` copia o conteúdo de uma região. A máquina de `lab/memoria` carrega um módulo que se esconde (`lab/memoria/modulo`) e abre conexões de teste. Regras em `internal/analysis/memoria_lnx.go` e `memoria_fundo.go` (módulos, soquetes, extração do trecho injetado e o despejo das regiões para o YARA); memória que não pôde ser lida vira aviso, nunca silêncio. Leitura nova entra em `conferirFundo` (comparação com o `/proc` da máquina) e os quatro recortes de `testdata/` são regravados |
| `internal/artefatos/lnk/`, `jumplist/` | Atalhos (MS-SHLLINK) e Jump Lists (CFB + DestList; customDestinations) |
| `internal/artefatos/sqlite/` | Leitor próprio de SQLite, só leitura, com `-wal` (histórico de navegadores); sem dependência externa |
| `internal/artefatos/utmp/`, `auditd/` | wtmp/btmp/utmp e log do auditd (Linux) |
| `internal/collector/isolamento.go`, `camadas.go`, `internal/analysis/conteineres_lnx.go`, `k8s_lnx.go` | Contêineres e Kubernetes (Linux). Coletores nativos `isolamento_proc` (cgroup e espaços de nomes de cada processo) e `camadas_gravaveis` (camada de cima de cada montagem overlay, sem seguir link, com limites). Na análise, `conteineres_lnx.go` junta os contêineres de Docker, Podman e `crictl` e aplica as regras `lnx.conteiner.*` (um achado de configuração por contêiner, o mais grave; `kube-system` em baixa; fuga = cgroup de contêiner no espaço de montagem do PID 1); `k8s_lnx.go` lê o `crictl inspect`, os manifestos de pods estáticos, a configuração do kubelet e o log de auditoria do servidor da API (`lnx.k8s.*`). Regras: nada de chave ou credencial do cluster na coleta (`admin.conf`, `pki/`); o que os componentes do próprio cluster fazem não vira achado; log de auditoria ausente vira frase no relatório, nunca silêncio. Prova em `lab/conteineres` (Docker isolado e cluster `kind`), com `conferir.py` próprio; regra nova entra lá com cenário e a máquina limpa continua sem alerta alto |
| `internal/artefatos/cron/` | Linhas de crontab e anacrontab: separa o agendamento do comando e aponta os arquivos executados. Usado pelo coletor nativo `alvos_cron` (`persistencia/cron_alvos.jsonl`) e pelas regras `lnx.persistencia.cron_caminho` e `cron_script` |
| `internal/sigma/` | Motor Sigma; `regras/sigmahq.zip` embutido (2.080 regras, DRL 1.1; `gerar_pacote.go` regenera; o zip tem exceção no .gitignore) |
| `internal/analysis/` | Análise do pacote: regras próprias Win/Linux, Sigma, IOC/YARA, linha de base, linha do tempo, risco, relatório HTML, rascunho ANPD |
| `internal/analysis/exportar.go` | `pentefino exportar`: Timesketch, ECS (8.11), l2tcsv e bodyfile (no Windows, da `$MFT`); docs/EXPORTACAO.md |
| `internal/analysis/laudo.go`, `internal/pdf/` | `relatorio_tecnico.pdf` pelas fases do NIST SP 800-86; gerador de PDF próprio (fontes padrão, WinAnsi) |
| `cmd/pacotes/` | Pacotes de instalação da release, chamado pelo `build.sh` depois dos binários: `.deb` (`deb.go`), `.rpm` (`rpm.go`), imagem OCI da central (`oci.go`) e manifestos de winget, Scoop e Homebrew (`manifestos.go`). Tudo escrito à mão, sem `dpkg`, `rpmbuild` nem `docker`, com data e dono fixos (`dataFixa`): o resultado tem de ser idêntico byte a byte entre dois builds (`TestPacotesReproduziveis`). Os arquivos saem soltos na pasta de saída, sem subpasta, porque a release anexa `dist/*`. Arquivo novo na release entra também na lista do `sha256sum` do `build.sh` e na tabela de docs/RELEASE.md |
| `cmd/site/` | Site de documentação: `go run ./cmd/site -saida site` transforma o README e `docs/*.md` em HTML estático com a identidade de `internal/analysis/estilo.go`. `markdown.go` é um conversor próprio, só com o que os documentos usam; HTML dentro do Markdown só passa se estiver na lista de marcas permitidas, e imagem de endereço externo é descartada. Regras: sem JavaScript, sem biblioteca e sem recurso de fora; documento novo em `docs/` entra na lista `paginas` de `main.go` (o teste reclama); `TestSiteDoRepositorio` reprova link interno ou âncora quebrados, então âncora em link entre documentos tem de seguir o título. A pasta `site/` não é versionada; o `site.yml` publica no Pages quando sai uma release |
| `cmd/sbom/` | SBOM CycloneDX lido dos binários; usado pelo `build.sh`. Módulo novo precisa de licença registrada nele e no NOTICE |
| `internal/collector/raiz.go` | `coletar -raiz`: coleta de disco montado. Todo caminho passa por `resolverNaRaiz` (link absoluto ou `..` nunca sai do disco); `Env.Globs`/`Env.NoDisco` são o que os coletores nativos de arquivo usam. docs/DISCO_E_AMOSTRAS.md |
| `cmd/pentefino/amostras.go` | `coletar -amostras`: pacote cifrado com os arquivos de `Achado.Arquivos` (regra nova que conhece o arquivo suspeito deve chamar `.arq(caminho)`) |
| `internal/central/` | `pentefino central`: esteira por pacote (`central.go`: hash, decifrar, selo, assinatura, analisar, estado em `estado.jsonl`, quarentena), recebimento por HTTP e painel (`http.go`), webhook (`aviso.go`), índice (`indice.go`), casos (`casos.go`: pacotes agrupados pelo `-caso`, página e consolidado por caso, e o registro de estado, responsável e anotações em `casos.jsonl`, só de acréscimo). Regras: nada recebido é executado, amostras nunca são decifradas, aviso sem evidência, anotação nunca altera evidência, e a única escrita pelo painel é o registro num caso (recusado a token de leitura e a pedido de outra página). docs/CENTRAL.md |
| `internal/parecer/`, `cmd/pentefino/explicar.go` | `pentefino explicar` (opcional): resumo dos achados lido de `achados.json` (`resumo.go`), troca de máquinas, usuários, endereços, domínios, hashes e caminhos por apelidos, com conferência antes do envio e volta dos nomes na resposta (`apelidos.go`), e os dois destinos por HTTP com a biblioteca padrão (`modelo.go`: Ollama local e API da Anthropic). Regras: nunca roda na coleta nem é chamado por outro comando; nada sai da máquina sem `-externo` (ou Ollama remoto) e confirmação; o que foi enviado fica em `parecer_enviado.txt`; o parecer sai marcado como texto gerado; padrão novo de troca entra com caso em `TestTrocar` e o fuzzing (`FuzzTrocar`) tem de passar. docs/EXPLICAR.md |
| `internal/contencao/`, `cmd/pentefino/conter.go` | `pentefino conter`: medidas que podem ser desfeitas na máquina coletada (isolar a rede, bloquear conta local, suspender processo). `contencao.go` confere o pacote (`Abrir`), monta o plano sem alterar nada (`Planejar`), aplica, desfaz e grava o registro encadeado `<pacote>_contencao.jsonl`; `medidas_lnx.go` (nftables, `usermod`) e `medidas_win.go` (Firewall e contas por PowerShell) só montam comandos e compilam em qualquer sistema, para os testes; `sistema_*.go` é o que executa de verdade. Regras: só com pacote íntegro desta máquina; toda medida guarda o estado anterior e tem desfazer; nada que corte o acesso de quem opera; nenhuma medida destrutiva (não encerra, não apaga, não exclui); medida nova entra com prova em `lab/contencao` (Linux) e `lab/vm/tarefas/contencao.ps1` (Windows), incluindo o desfazer. docs/CONTER.md |
| `internal/analysis/excecoes.go`, `hashes.go`, `internal/reputacao/` | Controle de falso positivo: exceções da equipe (`-excecoes`; o achado aceito nunca some, vai para `Resultado.Aceitos`), hashes conhecidos (`-hashes-bons`) e reputação online só com o hash (`-reputacao`, nunca na coleta). docs/REPUTACAO.md |
| `internal/analysis/regras_equipe.go` | Regras de achado da equipe em YAML (`-regras`, `pentefino regras -validar/-testar`); formato em docs/REGRAS.md, exemplo em docs/exemplos/regras (usado nos testes e no laboratório) |
| `internal/analysis/historia.go` | História do incidente: achados em ordem de data e por etapa do ataque (técnica ATT&CK → etapa), lacunas e providências. Não cria achado; só reorganiza. Regra: falar em indício, nunca em certeza |
| `internal/analysis/estilo.go` | Identidade visual dos HTML (relatório, consolidado, rascunho ANPD): CSS e marca compartilhados. Regra: leve, só fontes do sistema, sem imagem, biblioteca, sombra ou animação |
| `internal/analysis/alcance_win.go` | Alcance de cifragem em massa medido no diário USN (extensão nova, arquivos, pastas, início e fim, nota de resgate): achado `win.ransomware.cifragem_em_massa`, seção no relatório e no PDF, parágrafo no rascunho da ANPD. Os limites (`minArquivosCifrados` etc.) e as listas de extensões comuns ficam no topo do arquivo |
| `internal/analysis/consolidar.go` | `pentefino consolidar`: ranking por risco, raridade entre máquinas e IOC por máquina |
| `internal/analysis/acessos.go`, `mapa.go` | Mapa do incidente: `acessos.go` tira de cada coleta os logons vindos de outro endereço (`Resultado.Acessos`, `acessos.csv`); `mapa.go` cruza os de todas as coletas no `consolidar` (nós, setas, contas em várias máquinas, linha do tempo única) e desenha o SVG. Não cria achado: a seta prova o logon, não a invasão. Prova no laboratório: `lab/remoto/saltar.sh` |
| `lab/vm/` | Laboratório Windows em máquina virtual local (QEMU em contêiner, sem rede): `rodar.sh` sobe uma máquina instalada com uma pasta de entrada e um volume de saída e roda uma tarefa (`tarefas/laboratorio.cmd`, `tarefas/gotest.cmd`, `tarefas/conferencia.cmd`, `tarefas/contencao.cmd`); `conferir.sh` aprova ou reprova o resultado. A máquina limpa é instalada por `lab/memoria/windows/gerar.sh` com `LIMPA=1` |
| `lab/comparativo/` | Comparativo medido com UAC, Velociraptor e CyLR nos cenários do laboratório: `linux.sh` e `dentro.sh` (um contêiner sem rede por ferramenta e por rodada), `windows.sh`, `windows.cmd` e `medir.ps1` (a máquina virtual de `lab/vm`), `conferir.py` (marcadores por cenário, medianas, o que a análise apontou) e `resultados/`. Regras: as ferramentas de terceiros não entram no repositório e só rodam dentro do contêiner ou da máquina virtual; os roteiros do laboratório saem da máquina antes da coleta; no Windows, o registro do PowerShell só vale para o W5. Resultado em docs/COMPARATIVO.md |
| `lab/` | Laboratório: `simular`/`limpar` com 18 cenários Windows e 14 Linux (W14, W18 e L10 a L12 opcionais: pedem Python, uma segunda máquina, Docker ou auditd), `conferir.py`, `conferir_ez.py` (desempata tamanho com o disco e, se ele não servir, com o dado bruto da `$MFT`), `despejar_mft.py` (atributos brutos de um arquivo na `$MFT`), `conferir_volatility.py` (memória do Windows e do Linux x Volatility 3), `conferir_auditd.py`, `gerar_historico.py`, ROTEIRO.md |
| `docs/` | MANUAL (documento completo, com capturas em `docs/img/manual` geradas por `docs/exemplos/demonstracao/rodar.sh`; refazer as capturas quando a saída de um comando ou o relatório mudar), DESENHO (arquitetura), ANALISE, DEFINICOES, ASSINATURA, GUIA_EQUIPES, INICIO_RAPIDO, PLAYBOOKS, EXPORTACAO, RELEASE, COMPARATIVO, PLANO; `README.en.md` na raiz (manter em dia com o README) |

## Regras de qualidade

- Leitor de formato binário precisa de teste com arquivo real (em `testdata/`,
  com origem e licença no `LEIAME.md` da pasta), teste de fuzzing e não pode
  entrar em pânico com entrada malformada (limites de profundidade/visitas).
- Todo leitor que interpreta artefato é conferido com uma ferramenta de
  referência (Eric Zimmerman, python-evtx, Plaso). Divergência é defeito.
- Análise lê sempre o pacote selado, nunca a máquina viva.
- Nada de rede durante a coleta, exceto o que o usuário pedir (carimbo do
  tempo, envio do pacote).
- Achado novo precisa de cenário no `lab/` que o prove e não pode disparar na
  máquina limpa (meta: zero alerta alto na linha de base).

## CI (GitHub Actions)

| Workflow | O que faz |
|---|---|
| `ci.yml` | govulncheck, gofmt, vet e testes em windows-latest e ubuntu-latest, coleta real assinada com TSA + `verificar` |
| `laboratorio.yml` | Roda os cenários de ataque e a linha de base (push na main ou manual); no Linux abre o bodyfile no `mactime` e compara o auditd com o `ausearch` |
| `memoria.yml` | Captura real de RAM com AVML e WinPmem e confere com Volatility 3 |
| `conferencia.yml` | Compara `interpretar` com PECmd, AppCompatCacheParser, AmcacheParser, EvtxECmd, MFTECmd, LECmd e JLECmd no Windows, e o bodyfile da `$MFT` com o MFTECmd; num Ubuntu, compara o leitor ESE com a dissect.esedb |
| `interoperabilidade.yml` | Importa a exportação num Timesketch, num Elasticsearch com ECS estrito e num OpenSearch; `mactime` e colunas do l2tcsv |
| `release.yml` | Compila, gera o SBOM, assina o `SHA256SUMS` (segredo `CHAVE_RELEASE`) e anexa tudo quando o mantenedor publica a release |

O `ci.yml` também prova o build reproduzível (dois builds em pastas diferentes, Linux x Windows), valida o SBOM e a assinatura do `SHA256SUMS`.

## Onde paramos (2026-12-16)

- Releases publicadas: v0.1.0, v0.2.0, v0.3.0 (Fase 1), v0.4.0 (Fase 2, PR #2)
  e v0.5.0 (Fase 3, PR #4: perfis por cenário, pacote cifrado, envio, `remoto`,
  `consolidar` e guia de disparo).
- Na `main`: Fase 4 (PR #6: exportação Timesketch/ECS/l2tcsv/bodyfile, relatório
  técnico em PDF, build reproduzível, SBOM, `SHA256SUMS` assinado, README PT e
  EN, início rápido, playbooks), assistente de duplo clique (PR #7) e história
  do incidente no relatório (PR #8).
- Em 14/12 entraram na `main`, na ordem, os PRs #9 a #21: regras da equipe em
  YAML (#9), disco montado e pacote de amostras (#10), exceções, hashes
  conhecidos e reputação por hash (#11), central automática (#12), manual com
  capturas de execução real (#13), troca de nome para Pente-fino Forense,
  comando `pentefino` (#14; o nome Bem-te-vi nunca chegou a uma release), datas
  adulteradas (#15), alcance da cifragem (#16), SRUM e leitor ESE (#17), mapa
  do incidente entre máquinas (#18), assinatura com certificado ICP-Brasil
  (#19) e leitura própria da memória RAM do Linux (#20) e do Windows (#21), as
  duas experimentais. O merge foi feito com a CI parada: antes dele, no topo
  da pilha, só rodaram `gofmt`, `go vet` (Linux e `GOOS=windows`) e
  `go test ./...` no Linux. Não há PR aberto.
- A memória do Windows foi conferida em Server 2022, Windows 10 22H2 e
  Windows 11 24H2, sempre em máquina virtual (sem VBS).
- Sem a CI, o Windows é provado em máquinas virtuais locais (`lab/vm`, guia em
  lab/vm/LEIAME.md): em 14/12 o roteiro do laboratório passou no Windows 10 e
  no 11 (máquina limpa sem alerta alto, 15 de 18 cenários) e `go vet` e
  `go test ./...` passaram dentro dos dois. Antes de mexer em coleta ou em
  regra do Windows, rode de novo. Os discos das máquinas limpas ficam em
  `~/.cache/pentefino-lab/win` (`limpa10`, `limpa11`) na máquina de
  desenvolvimento. A conferência dos leitores com as ferramentas do Eric
  Zimmerman também roda lá (`lab/vm/preparar_conferencia.sh`,
  `tarefas/conferencia.cmd`, depois `lab/conferir_ez.py` com `PENTEFINO_MFT`):
  em 14/12 as onze comparações bateram nos dois sistemas, depois de corrigido
  o leitor ESE, que recusava o `SRUDB.dat` do Windows 11. Os zips das
  ferramentas e o runtime do .NET 10 ficam em `~/.cache/pentefino-lab/win/ez`.
  Com isso a etapa "fechar e provar" está completa.
- Relatório interativo (primeira entrega da etapa 2): busca e filtros nos
  achados e linha do tempo inteira no HTML, em formato compacto
  (`compactarEventos` em `internal/analysis/relatorio.go`; o JavaScript do
  relatório lê esse formato). Tela do relatório se confere abrindo num
  navegador de verdade: `PENTEFINO_RELATORIO_GRANDE=arquivo.html go test
  ./internal/analysis -run RelatorioComCem` grava um relatório com 100 mil
  eventos para isso.
- Central com casos (segunda entrega da etapa 2). Para ver o painel num
  navegador: `PENTEFINO_CENTRAL_DE_TESTE=pasta go test ./internal/central
  -run 'TestCasos$'` deixa uma central montada, e `pentefino central -pasta
  pasta -escutar 127.0.0.1:18443 -painel -token-arquivo ...` a serve.
- `pentefino explicar` (terceira entrega da etapa 2), em 15/12. Conferido
  com servidores de teste, com as análises do laboratório
  (`PENTEFINO_ANALISES=pasta1:pasta2 go test ./internal/parecer`) e com um
  Ollama de verdade na máquina de desenvolvimento. A API da Anthropic real
  não foi chamada: gasta crédito e manda dado para fora, então fica para o
  mantenedor decidir.
- `pentefino conter` (quarta e última entrega da etapa 2), em 15/12. Provado
  de verdade no Linux (`lab/contencao/isolar_linux.sh`, sem root, e
  `conta_linux.sh`, em contêiner) e no Windows 10 e 11
  (`lab/vm/tarefas/contencao.cmd`), sempre com o desfazer; tabela em
  lab/ROTEIRO.md. Ao mexer numa medida, rode os três de novo. Cuidado ao
  escrever tarefa para a máquina virtual: o `net user` para e faz uma
  pergunta quando a senha passa de 14 caracteres, e a tarefa fica presa.
  Com isso a etapa 2 está completa.
- Memória mais funda (primeira entrega da etapa 3), parte do Linux, em
  15/12: módulos do kernel, soquetes, YARA por processo e trecho injetado.
  As imagens inteiras se refazem com `lab/memoria/gerar.sh` (uns 2 minutos
  cada, com Docker) e a prova de ponta a ponta com o `yara` de verdade está
  em lab/ROTEIRO.md, seção 10. A parte do Windows entrou em 16/12: módulos
  do kernel, trecho injetado e YARA por processo, conferidos no Server 2022,
  no Windows 10 e no 11 (imagens inteiras em `~/.cache/pentefino-lab/win`,
  pastas `mem2022`, `mem10`, `mem11` e `mem10e`, esta com uma coleta de
  verdade ao lado; PDBs em `saida`, `saida10` e `saida11`). O Server 2022
  de `trabalho` não tem área de trabalho: a tarefa é disparada com
  `TECLAS=core`. Em 16/12 a leitura do Windows foi comparada com o
  Volatility 3 nas três imagens, sem diferença em processos, módulos e
  regiões (`lab/memoria/windows/volatility.sh` e
  `lab/conferir_volatility.py`; o Volatility instalado fica em
  `~/.cache/pentefino-lab/vol3`). Ao mexer no leitor do Windows, rode de
  novo. Em 17/12 a mesma comparação foi feita no Linux
  (`lab/memoria/volatility.sh`): as imagens foram refeitas com kernels que
  têm pacote de depuração publicado (`NUCLEO=5.15.0-204-generic`,
  `6.8.0-149-generic`, `7.0.0-44-generic`) e processos, módulos, regiões e
  soquetes saíram sem diferença; no 7.0 os plugins de módulos do Volatility
  2.28.2 só rodam com o remendo de uma linha que o `volatility.sh` aplica
  no contêiner (e registra em `<plugin>.remendo`). Hora de início e YARA
  por processo (`volatility.sh ... regras.yar`) também comparados; com
  paginação de 5 níveis o Volatility 2.28.2 não lê a imagem, só a varredura
  física dele serve de comparação. As tabelas de símbolos e o
  `dwarf2json` ficam em `~/.cache/pentefino-lab/vol3/linux`; os pacotes de
  depuração (1 a 2 GB cada) foram apagados.
- Contêineres e Kubernetes (segunda entrega da etapa 3), em 16/12: provado
  num Docker isolado (5 cenários) e num cluster `kind` de um nó com a
  auditoria ligada (8 cenários), máquina limpa sem alerta alto, com o perfil
  `completo` e com o `conteineres` (lab/ROTEIRO.md, seção 11). O `kind`
  (v0.33.0) fica em `~/.cache/pentefino-lab/kind` e as imagens no Docker
  local. Ao mexer em regra `lnx.conteiner.*` ou `lnx.k8s.*`, rode os dois de
  novo. Sem laboratório: Podman, CRI-O, k3s, rke2, cgroup v1 e cluster
  gerenciado. Com isso a etapa 3 está fechada: nuvem e identidade saiu da
  v1.0.0 por decisão do mantenedor em 16/12 (nada foi escrito). Próxima
  etapa: lançamento (comparativo medido, pacotes, site, artigos, manual).
- Comparativo medido (etapa 4), em 16/12: docs/COMPARATIVO.md, com os
  roteiros em `lab/comparativo` e os arquivos baixados em
  `~/.cache/pentefino-lab/comparativo` (somas no LEIAME de lá). Ficou sem o
  KAPE, que o mantenedor precisa baixar. A primeira medição do Windows
  (perfil completo em 408 s) estava distorcida: o volume de saída da máquina
  virtual era USB 1.1. Com USB 3 (`lab/vm/vm.py`) e a bateria refeita, o
  perfil completo leva 54 s, 47 s com `-direto-no-zip`, opção que nasceu
  daí. O tempo da coleta acompanha o que se grava no destino. Em 17/12:
  o W5 (PowerShell codificado) passou a ser apontado pela regra
  `win.evento.powershell_codificado` (`internal/analysis/powershell_win.go`,
  evento 400 do registro clássico do PowerShell; laboratório refeito no
  Windows 10 e no 11), e o `-direto-no-zip` foi medido em destino lento
  (`SAIDA_LENTA=1`, USB 1.1): 216 s contra 401 s do perfil completo,
  mediana de três rodadas (`resultados/windows-destino-lento.json`). Uma
  rodada travou na coleta da máquina limpa e não se repetiu em quinze
  coletas no mesmo volume; causa desconhecida. Os
  testes do Go passaram dentro do Windows 10 e do 11 em 17/12.
  Da etapa 4 faltam os artigos e o manual com o vídeo.
- Da assinatura ICP-Brasil, depende do mantenedor: assinar com um e-CPF A1 real
  e validar no validar.iti.gov.br.
- **Caminho até a v1.0.0 (decidido em 14/12, detalhe em docs/PLANO.md):**
  primeiro fechar e provar o que existe em máquinas virtuais Windows criadas
  na máquina de desenvolvimento (memória no Windows 10 e 11, roteiro do
  laboratório, testes do Go no Windows); depois relatório interativo, central
  com casos, explicação por IA opcional e contenção guiada; depois memória
  mais funda e contêineres e Kubernetes (nuvem e identidade ficou de fora
  em 16/12); por fim
  comparativo medido, pacotes de instalação, site e artigos. Um PR por
  entrega, direto sobre a `main`. A CI segue parada por decisão do
  mantenedor: a conferência é local e cada PR diz o que não foi provado.
- A CI não roda desde 11/12: o GitHub Actions recusa os jobs por pagamento ou
  limite de gastos da conta. Nenhum workflow dos PRs #9 a #21 rodou em runner,
  inclusive os nomes trocados no #14. Testes no Windows, laboratório, RAM e
  conferência com as ferramentas de referência passam a ser feitos nas
  máquinas virtuais locais (etapa "fechar e provar").
- O repositório se chama `pentefino-forense` no GitHub (os endereços antigos
  `triagem-forense` e `bemtevi-forense` redirecionam), o mesmo caminho do
  módulo Go.
- **Nome e INPI (consultas de 14/12 e 18/12 no pePI, sem advogado):** o nome mudou de
  Bem-te-vi para Pente-fino porque "Bem-te-vi" não está livre nas classes 9 e
  42: "BemTeVi SISTEMAS" (909076189, classe 9, Vital Tech Indústria e
  Comércio) está em vigor até 29/08/2037, e o titular já apresentou oposição
  a outros pedidos "Bemtevi" na classe 9; há pedidos "Bemtevi" de terceiros em
  exame nas classes 9 e 42. "Pente-fino" foi consultado em 18/12 (base até a
  RPI 2919, de 15/12/2026; busca exata e por radical de "pente-fino", "pente fino" e
  "pentefino", sem classe e nas classes 9 e 42): não há registro em vigor nas
  classes 9 e 42, mas há um pedido de terceiro, "Pente Fino" (945956428,
  classe 42, marca mista, pessoa física), depositado em 18/11/2026 e publicado
  para oposição em 15/12/2026, com desenvolvimento de software, SaaS e PaaS na
  especificação; ainda sem exame de mérito. Na classe 9 só existe um pedido
  arquivado de 2007 (829562095, "máquina identificadora de fraudes"). Em
  vigor em outras classes: "PENTEFINO" (21 e 35) e "PENTE FINO" (38 e 41).
  Consultar de novo o 945956428 antes da v1.0.0. No GitHub há uns 30 projetos
  pequenos com "pentefino" ou "pente-fino" no nome, três deles de segurança,
  nenhum estabelecido. O mantenedor vai lançar como estudo acadêmico, sem fins
  comerciais e sem pedido de registro da marca.
- A vídeo-demonstração tem 145 s (refeita em 16/12): as cinco etapas feitas
  das saídas de `docs/exemplos/demonstracao` e um bloco com alcance da
  cifragem, SRUM, mapa do incidente, assinatura com certificado, memória RAM,
  casos na central e contenção. A fonte fica fora do repositório.
- Manual (etapa 4), em 16/12: o roteiro de demonstração rodou de novo com a
  versão atual e as 36 capturas, os textos de `terminal/` e os produtos de
  `saida/` foram regravados (a coleta passou de 53 para 68 artefatos no
  contêiner). O `parecer.md` de `saida/analise` não foi refeito: é o de
  15/12, sobre os mesmos achados. Com isso a etapa 4 está completa, salvo os
  artigos, que esperam a revisão do mantenedor.
- Para fechar a Fase 4, falta o mantenedor: revisar o `relatorio_tecnico.pdf`;
  pedir a uma pessoa de fora que siga o docs/INICIO_RAPIDO.md; decidir sobre o
  nome diante do pedido de terceiro na classe 42 (item acima), decidir a publicação do repositório e a v1.0.0.
- A chave de release já existe: a pública está em
  `docs/chave_release_publica.pem` e a privada no segredo `CHAVE_RELEASE`. A
  primeira release assinada ainda não saiu, então o caminho do `release.yml`
  com a chave de verdade ainda não foi exercitado.
- A prova do Timesketch roda só na CI (`interoperabilidade.yml`), não na
  máquina de desenvolvimento.
- Pendências do mantenedor em VM: rodar o roteiro `lab/ROTEIRO.md` num Windows
  10/11 (WinPmem, conferência do NTFS com FTK Imager, Sigma ligado, linha do
  tempo com 100 mil eventos de máquina real; com dados de teste o relatório
  já abre com 100 mil); repetir a Fase 3 fora
  da CI: `pentefino remoto` em 4 a 5 VMs (SSH e WinRM, inclusive conta de
  domínio), envio a um armazenamento S3 real e as receitas de PsExec, GPO e
  Intune de docs/DISPARO.md (o MinIO comunitário deixou de distribuir binários;
  a CI usa o SeaweedFS). Das frentes novas: duplo clique com UAC (#7), central
  com webhook real, proxy e coletor Windows (#12), consulta real ao
  VirusTotal/MalwareBazaar (#11) e disco real de máquina desligada (#10).
- Código ainda não começado: envio por SFTP (P3).
- Site de documentação (16/12): gerado por `cmd/site` e conferido num
  navegador; o `site.yml` e o GitHub Pages só serão exercitados quando o
  repositório abrir.

## Relação com o Projeto de Aplicação

O documento da disciplina (proposta de intervenção em 3 processos, empresa
fictícia "Empresa Alfa", entrega em fev/2027) não é mantido neste repositório.
A ferramenta entra nele como a **ação 3 do plano 5W2H do Processo 1** (validar
o coletor em laboratório), não como capítulo próprio. Regra: o documento só
cita capacidades que já saíram numa release e passaram no laboratório. O plano
prevê três atualizações do texto: v2 (citações da v0.2.0), v3 até 16/1 (v0.3.0
e v0.4.0) e versão final depois da v1.0.0. O mapa de capacidade para seção do
documento está no plano original; em resumo:

| Capacidade | Onde entra no documento |
|---|---|
| Coletor validado com 20 cenários e máquina limpa | Processo 1, ação 3 e item 1.4 (ISO/IEC 27041) |
| Hashes, assinatura, carimbo do tempo | Processo 1, ação 4 (CPP 158-A a 158-F, MP 2.200-2/2001) |
| Rascunho de comunicado à ANPD | Processo 3, ações 3 e 4 |
| Definições de artefatos e perfis | Processo 1, ação 2 |
| Interpretação, Sigma e risco | Processo 1, itens 1.4 e 1.6 (NIST SP 800-86, ISO/IEC 27042) |
| Coleta remota, pacote cifrado, consolidação | Processo 1, item 1.6 e ação 5 |
| Exportação ECS/Timesketch | Processo 2, ações 3 e 5 |
