# Definições de artefatos

Tudo o que o triagem coleta está descrito em arquivos YAML. Os arquivos oficiais ficam em [`definicoes/`](../definicoes/), um por sistema e fase da ordem de volatilidade, e vão embutidos no binário. A equipe pode somar os seus sem recompilar.

## Usar definições da equipe

```bash
pentefino definicoes -exportar minhas-definicoes   # copia as embutidas para consulta
# crie minhas-definicoes/equipe.yaml (veja os exemplos abaixo)
pentefino definicoes -validar minhas-definicoes    # confere Linux e Windows
pentefino listar -definicoes minhas-definicoes     # mostra a lista final
pentefino coletar -definicoes minhas-definicoes -caso INC-001 -responsavel "Nome"
```

Na pasta passada em `-definicoes` são lidos, em ordem alfabética:

- os arquivos `*.yaml` e `*.yml` da raiz, que valem para os dois sistemas;
- os de `linux/` ou `windows/`, que valem só para aquele sistema.

As cópias exportadas ficam em `embutidas/` e **não** são lidas, para não duplicar nada.

Regras de combinação:

| Situação | Resultado |
|---|---|
| `id` novo | O artefato é acrescentado na fase indicada |
| `id` igual a um embutido | A definição da equipe substitui a embutida |
| `desativar: true` | O artefato embutido com esse `id` não é coletado |
| `sistema: linux` ou `sistema: windows` | Num arquivo da raiz, restringe a definição a um sistema |

Cada arquivo usado, embutido ou externo, entra no `manifesto.json` com o seu SHA-256, e os externos aparecem também no `cadeia_de_custodia.txt`. Assim outro examinador sabe exatamente o que foi mandado coletar.

> **Atenção:** definições externas executam os comandos que estiverem escritos nelas, com o privilégio da coleta. Guarde a pasta da equipe com o mesmo cuidado do próprio executável.

## Formato

```yaml
artefatos:
  - id: categoria.nome          # único; aparece no manifesto
    descricao: Texto para o relatório e para o listar
    categoria: persistencia     # agrupa no manifesto e na análise
    fase: persistencia          # ram, memoria, rede, sistema, persistencia, logs ou arquivos
    perfil: completo            # opcional: rapido (padrão) ou completo
    admin: true                 # opcional: só coleta com privilégio administrativo
    tempo_limite: 5m            # opcional: padrão é o -timeout da coleta (2m)
    max_arquivo_mb: 2048        # opcional: substitui -max-arquivo para este artefato
    omitir_esparso_inicial: true # opcional, só com ntfs
    # ... exatamente um tipo de coleta (tabela abaixo)
    saida: persistencia/x.txt   # caminho relativo com /; obrigatório exceto em arquivos e sombra
```

Campos desconhecidos são rejeitados, para que um erro de digitação não vire um artefato que some em silêncio.

### Tipos de coleta

| Campo | O que faz | Sistemas |
|---|---|---|
| `comando: [prog, arg1, arg2]` | Executa o programa e grava a saída padrão em `saida`. O programa só é procurado nos diretórios do sistema (`/usr/bin`, `System32` etc.), nunca no `PATH` da máquina investigada | Ambos |
| `shell: '...'` | Executa o script com `sh -c` | Linux |
| `powershell: '...'` | Executa o script no Windows PowerShell 5.1, sem perfil e com saída UTF-8. Com `formato: csv`, o resultado passa por `ConvertTo-Csv` | Windows |
| `exportar: [prog, ..., '{OUT}']` | Executa uma ferramenta que grava o próprio arquivo; `{OUT}` vira o caminho de `saida` | Ambos |
| `arquivos: ['padrão', ...]` | Copia os arquivos que casam com os padrões, preservando caminho e data. Aceita `*` e variáveis `%VAR%` ou `$VAR` | Ambos |
| `sombra: ['Users\*\NTUSER.DAT']` | Copia arquivos bloqueados a partir de uma cópia de sombra (VSS) temporária. Caminhos relativos à raiz da unidade do sistema | Windows |
| `ntfs: ['\$Extend\$UsnJrnl:$J']` | Lê os arquivos direto do volume NTFS do sistema em modo bruto, sem passar pela API do Windows: copia metarquivos (`$LogFile`, `$UsnJrnl`), arquivos bloqueados e streams nomeados (`arquivo:stream`). Aceita `*` e `?` por componente, sem diferenciar maiúsculas. Com `omitir_esparso_inicial: true`, o trecho esparso do início não é gravado e o tamanho omitido fica no manifesto. Arquivos comprimidos ou cifrados pelo NTFS (inclusive CompactOS) são recusados com erro explícito | Windows |
| `nativo: nome` | Coletor escrito em Go, listado abaixo | Conforme o coletor |

### Coletores nativos

| Nome | O que faz | Parâmetros |
|---|---|---|
| `host` | Identificação do host, relógio e interfaces (JSON) | |
| `processos_proc` | Processos lidos de `/proc`, com hash do executável e detecção de binário apagado | |
| `conexoes_proc` | Conexões lidas de `/proc/net`, com o processo dono | |
| `mft` | `$MFT` do volume do sistema, lida do disco em modo bruto | |
| `varrer_pastas` | Lista arquivos com tamanho, data e SHA-256, sem copiá-los | `pastas: [...]`, `profundidade: N` |
| `isolamento_proc` | Linux: para cada processo, o grupo de controle (cgroup) e os espaços de nomes (`mnt`, `pid`, `net`, `user`, `uts`, `ipc`, `cgroup`), em CSV. O cgroup diz a que contêiner o processo pertence; o espaço de montagem diz se ele continua isolado | |
| `camadas_gravaveis` | Linux: acha em `/proc/self/mountinfo` as montagens overlay (qualquer runtime) e lista a camada gravável de cada uma, uma linha JSON por arquivo: caminho, tipo (arquivo, link, apagado), modo, tamanho, data, se é executável, ELF ou script e o SHA-256 (até 64 MiB). Nunca segue link; para em 20 mil entradas por camada e 200 mil no total, e diz quando cortou | |
| `alvos_cron` | Linux: lê as tabelas de agendamento do cron e registra cada arquivo que elas executam, uma linha JSON por arquivo: caminho, onde é citado, modo, tamanho, data, SHA-256 e, se for um script de texto de até 256 KiB, o conteúdo. Não segue os scripts de `/etc/cron.daily` e semelhantes, que já são copiados inteiros | `pastas: [...]` (os arquivos de agendamento a ler) |
| `bodyfile` | Linux: grava inode, modo, dono, tamanho e as quatro datas (acesso, modificação, mudança e criação) de cada arquivo no formato body 3.x do Sleuth Kit, para o `mactime`. Não lê o conteúdo nem desce em outros sistemas de arquivos montados | `pastas: [...]`, `profundidade: N` |

## Perfis por cenário

Um arquivo de definições também pode trazer a chave `perfis`, com perfis de
coleta por tipo de incidente. O formato e os perfis embutidos estão em
[PERFIS.md](PERFIS.md).

## Exemplos

Coletar os logs de uma aplicação da empresa, nos dois sistemas:

```yaml
artefatos:
  - id: equipe.erp_logs
    descricao: Logs do ERP da empresa
    categoria: logs
    fase: logs
    arquivos: ['/opt/erp/logs/*.log', 'C:\ERP\logs\*.log']
```

Trocar o journal de 7 para 30 dias e desligar o `dmesg`, só no Linux (arquivo `linux/equipe.yaml`):

```yaml
artefatos:
  - id: logs.journal_recente
    descricao: Journal dos últimos 30 dias
    categoria: logs
    fase: logs
    tempo_limite: 10m
    comando: ['journalctl', '--no-pager', '-o', 'short-iso-precise', '--since', '-30d']
    saida: logs/journal_30d.txt
  - id: logs.dmesg
    desativar: true
```

Listar com hash o conteúdo de uma pasta de downloads no Windows (arquivo `windows/equipe.yaml`):

```yaml
artefatos:
  - id: equipe.downloads
    descricao: Arquivos baixados pelos usuários, com hash
    categoria: arquivos
    fase: arquivos
    nativo: varrer_pastas
    pastas: ['%SystemDrive%\Users\*\Downloads']
    profundidade: 2
    saida: arquivos/downloads.csv
```

## Mudar as definições oficiais

As definições em `definicoes/` são conferidas por um teste que compara a lista final de artefatos com a referência em `internal/collector/testdata/`. Ao mudar uma definição de propósito:

```bash
go test ./internal/collector -run Referencia -atualizar
git diff internal/collector/testdata/
```

Revise o diff: ele mostra exatamente o que passa a ser coletado de forma diferente.
