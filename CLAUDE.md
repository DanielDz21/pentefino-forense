# CLAUDE.md

Contexto para quem (pessoa ou Claude Code) continuar o desenvolvimento. Leia
também [docs/PLANO.md](docs/PLANO.md), que tem o plano até a v1.0.0 com o estado
de cada entrega.

## O que é

`triagem-forense` é um coletor e analisador de triagem forense para endpoints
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
- **Tudo em português:** mensagens da ferramenta, documentação, nomes de
  arquivos da coleta, mensagens de commit, nomes de identificadores novos.
- **Licença Apache 2.0.** Dependência externa nova é permitida "com equilíbrio":
  só quando poupa muito trabalho, licença compatível, projeto mantido, versão
  fixada, registrada no [NOTICE](NOTICE). Hoje são `gopkg.in/yaml.v3` e `filippo.io/age` (cifragem do pacote; traz
  `golang.org/x/crypto` e `x/sys`).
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
go build -o triagem ./cmd/triagem   # binário local
./build.sh v0.4.0                   # binários de release em dist/ + SHA256SUMS
gofmt -l .                          # precisa sair vazio (a CI confere)
go vet ./...
go test ./...
go test ./internal/collector -run Referencia -atualizar   # depois de mudar definicoes/
go test ./internal/artefatos/evtx -fuzz FuzzChunk -fuzztime 60s   # fuzzing dos leitores
```

Subcomandos: `coletar`, `verificar`, `listar` (`-so windows -markdown` gera a
tabela de docs/DESENHO.md), `analisar`, `interpretar` (artefato solto para
JSON lines), `chaves`, `assinar`, `decifrar`, `enviar`, `remoto`, `consolidar`, `definicoes`, `perfis`, `versao`.

## Mapa do código

| Caminho | Papel |
|---|---|
| `cmd/triagem/` | CLI (`main.go`, `interpretar.go`) |
| `definicoes/perfis.yaml` | Perfis de coleta por cenário (ransomware, vazamento, conta-comprometida, servidor-web, volateis), com perguntas e cenários do lab; `internal/collector/perfis.go`; docs/PERFIS.md é gerado por `triagem perfis -markdown` |
| `definicoes/{windows,linux}/N-fase.yaml` | Artefatos coletados, um arquivo por fase de volatilidade; embutidos no binário (`embed.go`), sobrescrevíveis com `-definicoes`. Formato em docs/DEFINICOES.md |
| `internal/collector/` | Execução da coleta, leitor NTFS bruto (`ntfs*.go`), VSS, limites |
| `internal/evidence/` | Manifesto, hashes, cadeia de custódia, pacote .zip |
| `internal/assinatura/` | Ed25519 e carimbo do tempo RFC 3161 |
| `internal/remoto/` | `triagem remoto`: disparo por SSH (`ssh.go`) e WinRM (`winrm.go`, `ntlm.go`), comandos por sistema (`plataforma.go`), orquestração e relatório (`remoto.go`); máquinas de laboratório em `lab/remoto/` |
| `internal/envio/` | Envio do pacote por PUT em URL pré-assinada ou cópia para pasta de rede, com retentativa, conferência e recibo (`coletar -enviar`, `enviar`) |
| `internal/cifra/` | Pacote cifrado no formato age (`coletar -cifrar`, `decifrar`, `chaves -cifragem`) |
| `internal/artefatos/evtx/` | Leitor EVTX próprio (BinXML) |
| `internal/artefatos/prefetch/` | Prefetch v17 a v31, incluindo MAM/LZXPRESS Huffman |
| `internal/artefatos/registro/` | Leitor regf com replay de .LOG1/.LOG2; Shimcache, Amcache, UserAssist, BAM, serviços, autoexecução, USB |
| `internal/artefatos/usn/`, `mft/` | Diário USN (`$UsnJrnl:$J`) e árvore de diretórios da `$MFT` |
| `internal/artefatos/lnk/`, `jumplist/` | Atalhos (MS-SHLLINK) e Jump Lists (CFB + DestList; customDestinations) |
| `internal/artefatos/sqlite/` | Leitor próprio de SQLite, só leitura, com `-wal` (histórico de navegadores); sem dependência externa |
| `internal/artefatos/utmp/`, `auditd/` | wtmp/btmp/utmp e log do auditd (Linux) |
| `internal/sigma/` | Motor Sigma; `regras/sigmahq.zip` embutido (2.080 regras, DRL 1.1; `gerar_pacote.go` regenera; o zip tem exceção no .gitignore) |
| `internal/analysis/` | Análise do pacote: regras próprias Win/Linux, Sigma, IOC/YARA, linha de base, linha do tempo, risco, relatório HTML, rascunho ANPD |
| `internal/analysis/consolidar.go` | `triagem consolidar`: ranking por risco, raridade entre máquinas e IOC por máquina |
| `lab/` | Laboratório: `simular`/`limpar` com 15 cenários Windows e 13 Linux (W14 e L10 a L12 opcionais: pedem Python, Docker ou auditd), `conferir.py`, `conferir_ez.py`, `conferir_auditd.py`, `gerar_historico.py`, ROTEIRO.md |
| `docs/` | DESENHO (arquitetura), ANALISE, DEFINICOES, ASSINATURA, GUIA_EQUIPES, PLANO |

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
| `conferencia.yml` | Compara `interpretar` com PECmd, AppCompatCacheParser, AmcacheParser, EvtxECmd, MFTECmd, LECmd e JLECmd no Windows |
| `release.yml` | Compila e anexa binários quando o mantenedor publica a release |

## Onde paramos (2026-12-10)

- Releases publicadas: v0.1.0, v0.2.0, v0.3.0 (Fase 1) e v0.4.0 (Fase 2,
  PR #2, com os P1 e os três P2: USN/LNK/Jump Lists, navegadores e Linux).
- Próximos passos de código, pela ordem do plano:
  1. Fase 3 (v0.5.0), em andamento na branch `fase3-escala`: perfis por
     cenário, pacote cifrado + `decifrar` e envio (URL pré-assinada ou pasta de
     rede), `triagem remoto` (SSH/WinRM) e `triagem consolidar` prontos (PR #4).
     O P2 (guia de disparo, docs/DISPARO.md) também. Falta o merge e a release
     v0.5.0, que são do mantenedor.
  2. Fase 4 (v1.0.0): exportação Timesketch/ECS/bodyfile, PDF para laudo,
     SBOM e build reproduzível, docs PT/EN e início rápido.
- Pendências do mantenedor: rodar o roteiro
  `lab/ROTEIRO.md` numa VM Windows 10/11 (inclui WinPmem e conferência do NTFS
  com FTK Imager); para a Fase 3, subir 4 a 5 VMs com SSH/WinRM e um armazenamento S3 (o MinIO
  comunitário deixou de distribuir binários; a CI usa o SeaweedFS).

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
