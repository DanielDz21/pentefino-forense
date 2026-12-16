<div align="center">

# Pente-fino Forense

**Automated forensic triage collector for Windows and Linux endpoints**

Named after the Brazilian expression *passar o pente-fino*, "to go over it with a fine-tooth comb": examine everything, down to the last detail, until what is hidden turns up. The command is `pentefino`.

A single executable that, in minutes, collects incident evidence in the right order, with hashes and chain of custody,<br>
and delivers a <b>triage report</b> that says what is suspicious, why, and what to do about it.

[Português](README.md) • **English**

</div>

---

> **Language note.** The tool was built for Brazilian incident response teams:
> its messages, report, file names and most of the documentation are in
> Portuguese. This page covers what you need to run it and read the results.
> Command names are Portuguese words; the table below translates them.

## Why

Small teams without a forensic analyst usually face an incident with two bad
options: reboot and reimage (destroying the evidence) or wait days for outside
help. `pentefino-forense` gives a third one: plug in a USB drive, run one
command, and get a sealed evidence package plus a report that a generalist can
act on.

- **One binary, nothing to install.** Written in Go. No Python, no .NET, no
  agent. Runs from removable media.
- **Order of volatility (RFC 3227).** Memory and live state first, then
  configuration, persistence, logs and files.
- **Sealed evidence.** SHA-256 of every artifact at write time, manifest,
  chain-of-custody form, optional Ed25519 signature and RFC 3161 timestamp,
  optional encryption ([age](https://age-encryption.org)).
- **Own parsers, checked against reference tools.** EVTX, Prefetch, registry
  hives (Shimcache, Amcache, UserAssist, BAM), `$MFT`, `$UsnJrnl`, LNK, Jump
  Lists, browser history (SQLite), wtmp/btmp and auditd are parsed by the tool
  itself and compared in CI with Eric Zimmerman's tools, python-evtx, the
  Sleuth Kit and `ausearch`. A Windows collection can be analysed on Linux.
- **Analysis included.** Built-in rules for Windows and Linux, 2,080 embedded
  [Sigma](https://github.com/SigmaHQ/sigma) rules, IOC and YARA matching,
  MITRE ATT&CK mapping, baseline comparison, a 0 to 100 risk score, a unified
  timeline, an HTML report and a PDF technical report organised by the NIST
  SP 800-86 phases. The HTML report is a single offline file: findings can be
  searched and filtered by severity, ATT&CK technique, category and rule
  origin, and the whole timeline (checked with 100,000 events) can be
  searched, filtered by source and narrowed to a time range.
- **Mounted disk and samples.** `-raiz` collects from a mounted disk or image
  (a Windows disk can be read on Linux); `-amostras` copies the suspicious
  files into a separate, always-encrypted package.
- **Deeper memory analysis, Linux and Windows (experimental).** From the RAM
  image: kernel modules read two ways (a module or driver removed from the
  list but still loaded is reported as hidden), the content of injected
  regions copied out for malware analysis, and YARA matches attributed to
  the process and region. On Linux, also the sockets of each process.
- **Reversible containment.** Once the package is sealed, `pentefino conter`
  isolates the host from the network while keeping the team's address
  reachable, locks a local account or suspends a process, on Linux and
  Windows. It checks the package first, shows what it will do, refuses to cut
  the operator's own access and writes every measure, with how to undo it, to
  a hash-chained record next to the package. `-desfazer` restores the previous
  state. See [docs/CONTER.md](docs/CONTER.md) (in Portuguese).
- **Optional AI explanation.** `pentefino explicar` asks a language model
  (a local Ollama by default; the Anthropic API only with `-externo` and a
  confirmation) for a plain-language reading of the findings. The model gets
  only a summary with hosts, users, addresses and paths replaced by aliases;
  what was sent is saved next to the result, and the text is marked as
  generated. It never runs during collection.
- **Automatic hub.** `pentefino central` runs on the machine of the team: it
  receives packages from collectors (watched folder or HTTPS PUT with token),
  verifies the seal, decrypts, analyzes, updates the fleet view and notifies a
  webhook. Tampered packages go to quarantine. Packages with the same case id
  form a case, with its own page, incident map, state, owner and dated,
  append-only notes that never touch the evidence; a read-only token only
  opens the panel.
- **Fewer false positives.** Team exceptions with reason, author and expiry
  (accepted findings stay visible, out of the risk score), known-good hash
  lists, and optional hash-only reputation lookups (VirusTotal, MalwareBazaar).
- **Team rules.** Detections written in YAML over any text, CSV or JSONL file
  in the package, validated and tested against a collection (`pentefino regras`).
- **Incident story**: the report lays out what the evidence suggests happened, in
  order and by attack stage, states what the narrative cannot answer, and lists
  what to do now and what not to do.
- **Fleet use.** Remote collection over SSH and WinRM, upload to pre-signed
  URLs, and cross-machine consolidation (risk ranking, rare items, IOC hits and
  an incident map: which machine logged on to which, with which account and in
  what order, a single timeline for all machines, and the internal machines
  that still need to be collected).
- **Containers and Kubernetes (Linux).** Inventory from Docker, Podman and the
  node runtime (`crictl`, containerd or CRI-O), the writable layer of every
  running container (what was created or changed after the image, with
  SHA-256), the cgroup and namespaces of every process, static pod manifests,
  the kubelet configuration and the API server audit log. Findings: program
  that did not come from the image, container process running outside the
  isolation, privileged pod or pod with the host root mounted, command run
  inside a pod, cluster-admin granted, secrets listed, static pod planted on
  the node, kubelet open to unauthenticated requests. Proven in an isolated
  Docker and in a one-node `kind` cluster (13 scenarios, clean node with no
  high alert).
- **Interoperability.** Exports to Timesketch, Elastic Common Schema
  (Elasticsearch, OpenSearch, Wazuh), log2timeline CSV and Sleuth Kit bodyfile.

## Quick start

Each release carries the standalone binaries plus `.deb` and `.rpm` packages, an
OCI container image of the hub (`pentefino central`) and manifests for winget,
Scoop and Homebrew, all listed in the signed `SHA256SUMS` and built
reproducibly (see [docs/RELEASE.md](docs/RELEASE.md), in Portuguese). On a
machine under investigation, always run the standalone binary from external
media.

No terminal needed: double-click the executable and a wizard (in Portuguese)
asks what happened, picks the collection profile, requests administrator
rights, collects, and opens the report. The commands below do the same from
the command line.

**1. Download** the binary for the suspect machine from the Releases page and
put it on a USB drive: `pentefino_windows_amd64.exe`, `pentefino_windows_arm64.exe`,
`pentefino_linux_amd64` or `pentefino_linux_arm64`. To check the download, see
[Verifying a release](#verifying-a-release).

**2. Collect**, as administrator, writing to the USB drive and not to the
suspect disk. `-caso` is your case or ticket id and `-responsavel` is your name;
both go to the chain-of-custody record.

```powershell
# Windows, in an elevated PowerShell
E:\pentefino_windows_amd64.exe coletar -caso INC-2027-001 -responsavel "Ana Souza" -saida E:\coletas
```

```sh
# Linux
sudo /media/usb/pentefino_linux_amd64 coletar -caso INC-2027-001 -responsavel "Ana Souza" -saida /media/usb/coletas
```

**3. Read the verdict** printed at the end, and write down the package hash:

```text
pacote: /media/usb/coletas/SRV-WEB01_INC-2027-001_20270115T120000Z.zip
sha256 do pacote: 9f2c41d07a8e6b35c1f04e2a7d9b8c63e5a1f0d2b47c86e93a5d0f1b2c3e4a57

ANÁLISE: Comprometimento provável: isole o equipamento da rede e acione o plano de resposta a incidentes.
achados: 2 crítica, 3 alta, 2 média, 1 baixa, 0 info
  [crítica] Força bruta seguida de login bem-sucedido a partir de 203.0.113.77
  [crítica] Processo com executável apagado: kdevtmpfsi
relatório: /media/usb/coletas/SRV-WEB01_INC-2027-001_20270115T120000Z_analise/relatorio.html
```

| Verdict (`ANÁLISE`) | Meaning |
|---|---|
| `Comprometimento provável` | Likely compromise: isolate the machine from the network (do not power it off) and start incident response |
| `Atividade suspeita` | Suspicious activity: read the high-severity findings; when in doubt, treat as a compromise |
| `Pontos de atenção` | Points of attention: usually configuration issues |
| `Nenhum indício relevante` | Nothing relevant found. This does not prove the machine is clean |

Severities: `crítica` (critical), `alta` (high), `média` (medium), `baixa` (low), `info`.

**4. Open the report** on another machine: `relatorio.html` in the folder
ending in `_analise` (works offline). `relatorio_tecnico.pdf` in the same
folder is the version to attach to a case file, with every artifact hash in an
annex. Anyone can later check the package:

```sh
pentefino verificar SRV-WEB01_INC-2027-001_20270115T120000Z.zip
# RESULTADO: íntegro, todos os hashes conferem   (intact, all hashes match)
```

## Commands

| Command | What it does |
|---|---|
| `coletar` | Collect on the current machine. Main options: `-caso`, `-responsavel`, `-saida` (output folder), `-perfil` (profile), `-memoria auto` (RAM capture with AVML/WinPmem; the analysis reads the image itself, experimental: processes, memory regions, hidden process, kernel modules, injected content and YARA per process. On Linux the kernel types and symbols are saved alongside; on Windows they come from `pentefino simbolos`, run on the analysis machine), `-base` (baseline package), `-chave` (sign), `-tsa padrao` (timestamp), `-cifrar` (encrypt), `-enviar` (upload) |
| `verificar` | Verify a package: hashes, signature and timestamp |
| `analisar` | Analyse a package again (`-ioc`, `-yara`, `-sigma`, `-base`, `-simbolos`) |
| `simbolos` | Prepare the Windows kernel symbols for reading the memory image (run on the analysis machine; downloads the public kernel PDB) |
| `exportar` | Export to Timesketch, ECS, l2tcsv and bodyfile (`-formato`) |
| `interpretar` | Parse loose artifacts (`.evtx`, `.pf`, registry hives, `$UsnJrnl:$J`, `$MFT`, `SRUDB.dat` and other ESE databases, `.lnk`, Jump Lists, SQLite, wtmp/btmp, `audit.log`) to JSON lines |
| `remoto` | Collect from many machines over SSH and WinRM |
| `consolidar` | Cross several collections: risk ranking, rare items, IOC hits per machine, incident map of logons between machines |
| `chaves`, `assinar`, `decifrar`, `enviar` | Generate keys, sign, decrypt and upload a package. `assinar -certificado file.pfx` also signs with an ICP-Brasil A1 certificate (detached CAdES for the package, PAdES inside the PDF report); `verificar` checks both |
| `perfis`, `listar`, `definicoes` | Show profiles, list artifacts, export or validate artifact definitions |
| `versao` | Version |

Every command accepts `-h`.

### Profiles (`-perfil`)

| Profile | When |
|---|---|
| `rapido` (default) | First response: decide about isolation in minutes |
| `completo` | Confirmed incident: adds registry hives, `$MFT`, `$UsnJrnl`, shadow-copy access to locked files, browser history, more logs |
| `volateis` | Volatile data only, right before isolating or powering off |
| `ransomware` | Encrypted machine: entry point, execution, persistence, defence evasion |
| `vazamento` | Data leak: opened files, removable media, browser, connections |
| `conta-comprometida` | Compromised account: logins, brute force, access left behind |
| `servidor-web` | Compromised web server: webshells, commands spawned by the web server |
| `conteineres` | Container host or Kubernetes node: containers with access to the host, programs that did not come from the image, processes outside the isolation, and what was done through the API server |

Artifacts are declared in YAML files embedded in the binary; a team can add its
own with `-definicoes` without recompiling.

## Exporting

```sh
pentefino exportar COLLECTION.zip        # writes COLLECTION_exportacao/
```

| File | Use |
|---|---|
| `timesketch.jsonl` | `timesketch_importer ... timesketch.jsonl` |
| `ecs_bulk.ndjson` | `curl -H 'Content-Type: application/x-ndjson' -XPOST host:9200/_bulk --data-binary @ecs_bulk.ndjson` (ECS 8.11, index `pentefino-forense`) |
| `ecs.ndjson` | One ECS document per line, for Filebeat, Logstash or Wazuh |
| `linha_do_tempo_l2t.csv` | log2timeline `l2tcsv` super timeline |
| `bodyfile.txt` | `mactime -b bodyfile.txt -d` (from `$MFT` on Windows) |

CI imports these into a real Timesketch, an Elasticsearch with the official ECS
template in strict mode, and OpenSearch; a rejected field fails the build.

## Verifying a release

Each release ships the binaries, `SHA256SUMS`, its Ed25519 signature
(`SHA256SUMS.sig`) with an RFC 3161 timestamp, and a CycloneDX SBOM
(`pentefino-forense.cdx.json`).

```sh
sha256sum -c SHA256SUMS --ignore-missing
pentefino verificar -chave-publica chave_release_publica.pem SHA256SUMS
```

The release public key is in
[docs/chave_release_publica.pem](docs/chave_release_publica.pem); its
fingerprint is `76cd:1928:36db:7c0a:71aa:463c:9043:9cf2`.

Builds are reproducible. The same commit yields byte-identical binaries on any
machine, so you can prove a release binary came from the published source:

```sh
git checkout v1.0.0 && ./build.sh v1.0.0 && cat dist/SHA256SUMS
```

## Building

Requires Go 1.26 or later.

```sh
go test ./...
go build -o pentefino ./cmd/pentefino
```

## Limits

- Triage is not a full forensic image. It examines what the chosen profile
  collected; no finding does not mean no compromise.
- Findings are rule-based leads. Confirmation and attribution are the
  analyst's job, using the cited evidence.
- Collection runs on the live, possibly compromised system. The tool reads
  `/proc` and raw NTFS directly where it can, but a kernel rootkit can still
  lie to it.
- No macOS support yet.

## Documentation (Portuguese)

The [manual](docs/MANUAL.md) covers the whole tool, with screenshots from a real run.

[Quick start](docs/INICIO_RAPIDO.md) ·
[Playbooks by scenario](docs/PLAYBOOKS.md) ·
[Guide for teams without a forensic analyst](docs/GUIA_EQUIPES.md) ·
[Profiles](docs/PERFIS.md) ·
[Artifact definitions](docs/DEFINICOES.md) ·
[Analysis](docs/ANALISE.md) ·
[Signature and timestamp](docs/ASSINATURA.md) ·
[Remote collection](docs/REMOTO.md) ·
[Mass deployment](docs/DISPARO.md) ·
[Upload](docs/ENVIO.md) ·
[Export](docs/EXPORTACAO.md) ·
[Releases](docs/RELEASE.md) ·
[Measured comparison with UAC, Velociraptor and CyLR](docs/COMPARATIVO.md) ·
[Design](docs/DESENHO.md)

## License

[Apache 2.0](LICENSE). Third-party components are listed in [NOTICE](NOTICE);
the embedded Sigma rules are under the Detection Rule License 1.1.
