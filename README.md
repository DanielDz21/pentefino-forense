# triagem-forense

Coletor de **triagem forense automatizada** para endpoints **Windows** e **Linux**, voltado à resposta a incidentes. Em poucos minutos, e com um único executável sem dependências, ele coleta os artefatos voláteis e não voláteis que o analista precisa para decidir sobre contenção, na **ordem de volatilidade**, com **hash SHA-256 de cada evidência** e **registro de cadeia de custódia**.

O desenho segue a NIST SP 800-86 (coleta, exame, análise e relato), a ISO/IEC 27037 (identificação, coleta, aquisição e preservação de evidência digital) e a RFC 3227 (ordem de volatilidade). Detalhes em [docs/DESENHO.md](docs/DESENHO.md).

> Ferramenta defensiva. Use somente em equipamentos sob sua responsabilidade ou com autorização formal.

## Uso rápido

Baixe o binário do seu sistema em `dist/` (ou compile, veja abaixo), copie para um pendrive ou compartilhamento de rede e execute **como administrador/root**:

```powershell
# Windows (PowerShell elevado), gravando direto na mídia externa E:
E:\triagem_windows_amd64.exe coletar -caso INC-2027-001 -responsavel "Daniel" -saida E:\coletas
```

```bash
# Linux
sudo /media/usb/triagem_linux_amd64 coletar -caso INC-2027-001 -responsavel "Daniel" -saida /media/usb/coletas
```

Ao final, a ferramenta imprime o caminho do pacote `.zip` e o seu SHA-256, que deve ser anotado no formulário de cadeia de custódia.

### Comandos

| Comando | O que faz |
|---|---|
| `coletar` | Executa a coleta no equipamento atual |
| `verificar <pasta ou .zip>` | Recalcula todos os hashes e aponta arquivos alterados, ausentes ou estranhos ao manifesto |
| `listar [-so windows\|linux] [-perfil rapido\|completo] [-markdown]` | Lista os artefatos coletados |
| `versao` | Mostra a versão |

### Opções de `coletar`

| Opção | Padrão | Descrição |
|---|---|---|
| `-caso` | (obrigatório) | Identificador do caso ou incidente |
| `-responsavel` | (obrigatório) | Quem executa a coleta |
| `-saida` | `.` | Pasta de destino. Prefira mídia externa ou rede para não sobrescrever espaço livre do disco investigado |
| `-perfil` | `rapido` | `rapido` (essencial, minutos) ou `completo` (inclui hives do registro, logs adicionais e varreduras de disco) |
| `-obs` | | Observações para a cadeia de custódia |
| `-max-arquivo` | `512` | Tamanho máximo (MB) de arquivo copiado ou com hash calculado |
| `-timeout` | `2m` | Tempo limite padrão por artefato |
| `-sem-zip` | `false` | Não empacotar em `.zip` |

## O que é gerado

```
HOST_INC-2027-001_20270115T120000Z/
├── manifesto.json          # cada artefato: origem, comando, horários UTC, status, SHA-256
├── SHA256SUMS              # compatível com `sha256sum -c`
├── cadeia_de_custodia.txt  # registro ISO/IEC 27037, com campos de transferência para assinatura
├── coleta.log              # log com horário UTC de cada passo
├── processos/  rede/  sessoes/  sistema/  contas/
├── persistencia/  logs/  registro/
└── arquivos/               # cópias de arquivos, preservando o caminho original
HOST_INC-2027-001_20270115T120000Z.zip
HOST_INC-2027-001_20270115T120000Z.zip.sha256
```

Cada artefato recebe um status: `ok`, `parcial` (saiu algo, mas com erro), `falha`, `indisponivel` (ferramenta ou arquivo não existe no sistema) ou `ignorado` (fora do perfil, sem privilégio ou acima do limite de tamanho). Nada é omitido em silêncio: a ausência de um artefato também fica registrada.

## Princípios de projeto

- **Binário único e estático (Go)**: nada é instalado no equipamento investigado.
- **Ordem de volatilidade**: processos e conexões primeiro, cópia de arquivos por último.
- **Executáveis confiáveis**: comandos do sistema são chamados só a partir de `System32` (Windows) ou `/usr/bin`, `/bin`, `/usr/sbin`, `/sbin` (Linux), com `PATH` controlado, para não executar binários plantados pelo atacante.
- **Coletores nativos** para o que mais importa: no Linux, processos e conexões são lidos direto de `/proc`, sem depender de `ps`/`ss`, e o executável de cada processo tem seu hash calculado via `/proc/<pid>/exe`, o que funciona mesmo se o binário foi apagado do disco.
- **Hash durante a gravação**: o SHA-256 é calculado no mesmo fluxo em que a evidência é escrita.
- **Falha isolada**: um artefato com erro não interrompe a coleta.

## Compilar

Requer Go 1.22 ou superior.

```bash
go test ./...
./build.sh v0.1.0      # gera dist/ para windows e linux (amd64 e arm64) com SHA256SUMS
```

## Limitações conhecidas (v0.1)

- **Não captura a memória RAM.** Para isso, use antes uma ferramenta dedicada (WinPmem, AVML ou LiME). Integração prevista para versão futura.
- **Arquivos bloqueados pelo Windows** (`$MFT`, `Amcache.hve`, `NTUSER.DAT` de usuários logados, `UsrClass.dat`) exigem leitura do NTFS em modo bruto e ficam para versão futura. Hives do sistema são exportadas com `reg save`.
- A coleta no Windows depende do Windows PowerShell 5.1 (presente desde o Windows 10 / Server 2016).
- A ferramenta roda sobre o sistema possivelmente comprometido. Um rootkit de kernel pode ocultar processos e conexões de qualquer coletor em modo usuário (limitação inerente à coleta *live*).

## Status

Projeto em desenvolvimento, criado como prova de conceito do Projeto de Aplicação da pós-graduação em Segurança da Informação (PUC-Campinas).
