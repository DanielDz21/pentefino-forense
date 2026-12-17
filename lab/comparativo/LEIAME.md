# Comparativo medido

Roda o Pente-fino Forense e outras ferramentas de coleta nos mesmos cenários
do laboratório e mede o que cada uma traz. O resultado comentado está em
[docs/COMPARATIVO.md](../../docs/COMPARATIVO.md); os números ficam em
`resultados/`.

## Ferramentas e versões

Baixadas das páginas oficiais de release, em 16/12/2026. Nenhuma entra no
repositório.

| Ferramenta | Versão | Arquivo | SHA-256 |
|---|---|---|---|
| Velociraptor | 0.77.4 | `velociraptor-v0.77.4-linux-amd64.gz` | `890c1b8458276909cfbbfb2edad2e0b9c31672b95532e41516c39d2537925157` |
| Velociraptor | 0.77.4 | `velociraptor-v0.77.4-windows-amd64.exe.gz` | `e90820fc0a129bb76e9990560d8620d4a3b7759a902e473c9887e8bcbe128512` |
| UAC | 3.5.0 | `uac-3.5.0.tar.gz` | `2c1aec27e5194453ed51e355a0c7c4bd1fe62274caca701f9b00be64544200bb` |
| CyLR | 2.2.0 | `CyLR_linux-x64.zip` | `20d1d6e6fb3112f5f68301f8405982dba645ea432fd2c60b1e81cd480e10c061` |
| CyLR | 2.2.0 | `CyLR_win-x64.zip` | `01bd0b6a035a984136647a053f39afa546b27d02f5f559e1d4c6b4c589799271` |

Origem: `github.com/Velocidex/velociraptor`, `github.com/tclahr/uac` e
`github.com/orlikoski/CyLR`. O KAPE não entrou: o download pede aceite de
licença no site do fabricante, então fica para o mantenedor baixar.

## Artefatos pedidos ao Velociraptor

Sem servidor, com `velociraptor artifacts collect` e os parâmetros padrão.

- **Linux (15):** `Linux.Sys.Pslist`, `Linux.Network.Netstat`, `Linux.Sys.Crontab`, `Linux.Sys.Services`, `Linux.Ssh.AuthorizedKeys`, `Linux.Sys.Users`, `Linux.Sys.Groups`, `Linux.Sys.SUID`, `Linux.Sys.BashHistory`, `Linux.Sys.LastUserLogin`, `Linux.Syslog.SSHLogin`, `Linux.Detection.AnomalousFiles`, `Linux.Mounts`, `Linux.Proc.Modules`, `Linux.Debian.Packages`.
- **Windows (17):** `Windows.System.Pslist`, `Windows.Network.Netstat`, `Windows.Sys.StartupItems`, `Windows.System.TaskScheduler`, `Windows.System.Services`, `Windows.Sys.Users`, `Windows.System.LocalAdmins`, `Windows.System.DNSCache`, `Windows.Persistence.PermanentWMIEvents`, `Windows.EventLogs.Evtx`, `Windows.Forensics.Prefetch`, `Windows.Forensics.Lnk`, `Windows.Applications.Chrome.History`, `Windows.Forensics.Usn`, `Windows.NTFS.MFT`, `Windows.Forensics.SRUM`, `Windows.Detection.Amcache`.

## Como repetir

```sh
# Linux: um contêiner novo e sem rede por ferramenta e por repetição
mkdir -p ferramentas && gunzip -c velociraptor-v0.77.4-linux-amd64.gz > ferramentas/velociraptor
chmod +x ferramentas/velociraptor
tar -xzf uac-3.5.0.tar.gz -C ferramentas
mkdir ferramentas/cylr && unzip CyLR_linux-x64.zip -d ferramentas/cylr
lab/comparativo/linux.sh ferramentas saida/linux
python3 lab/comparativo/conferir.py linux saida/linux --json lab/comparativo/resultados/linux.json --markdown

# Windows: a máquina virtual limpa de lab/vm, que volta ao início a cada rodada
mkdir ferramentas-win && gunzip -c velociraptor-v0.77.4-windows-amd64.exe.gz > ferramentas-win/velociraptor.exe
unzip CyLR_win-x64.zip -d ferramentas-win
lab/comparativo/windows.sh ~/.cache/pentefino-lab/win/limpa10 ferramentas-win saida/windows
python3 lab/comparativo/conferir.py windows saida/windows --json lab/comparativo/resultados/windows.json --markdown

# destino lento (USB 1.1), só o Pente-fino completo e o direto no zip
SAIDA_LENTA=1 FERRAMENTAS="pentefino-completo pentefino-direto" lab/comparativo/windows.sh ~/.cache/pentefino-lab/win/limpa10 ferramentas-win saida/lento
python3 lab/comparativo/conferir.py windows saida/lento --json lab/comparativo/resultados/windows-destino-lento.json
```

As ferramentas de terceiros só rodam dentro do contêiner e da máquina
virtual, nunca na máquina de desenvolvimento.

No Windows o Pente-fino roda em três variantes: `pentefino-rapido`,
`pentefino-completo` e `pentefino-direto` (perfil completo com
`-direto-no-zip`). Com `SAIDA_LENTA=1` o volume de saída da máquina virtual vira USB 1.1 (cerca de 1 MB/s), para medir destino lento. As variáveis `FERRAMENTAS` e `REPETICOES` do `windows.sh`
escolhem o que roda e quantas vezes.

O volume de saída da máquina virtual precisa ser USB 3, que é o que o
`lab/vm/vm.py` monta. Com USB 1.1 ele grava perto de 1 MB por segundo e o
tempo de cada ferramenta passa a medir só quanto ela grava: foi o que
distorceu a primeira medição (perfil completo em 408 s em vez de 54 s).

## O que cada arquivo faz

| Arquivo | Papel |
|---|---|
| `Dockerfile` | Máquina de teste do Linux: Ubuntu 24.04 com cron, python3 e syslog |
| `linux.sh`, `dentro.sh` | Sobem um contêiner por rodada, simulam os cenários e medem a ferramenta |
| `windows.sh`, `windows.cmd`, `medir.ps1` | O mesmo na máquina virtual do Windows |
| `conferir.py` | Procura o marcador de cada cenário no produto de cada ferramenta e junta as medidas |

## Critério

- **Coletado:** o marcador do cenário aparece em algum arquivo do produto,
  depois de abrir zip, tar e gzip. Vale para todas do mesmo jeito; os
  marcadores estão no topo do `conferir.py`.
- **Apontado:** a ferramenta diz, sem ninguém procurar, que aquilo é suspeito.
  Só se aplica a quem entrega análise.
- No Windows, o registro do PowerShell só vale para o cenário W5: o roteiro
  de simulação liga o registro de blocos de script, e o texto do próprio
  roteiro, com os marcadores de todos os cenários, fica gravado ali. O
  conferidor tira esses eventos antes de procurar os outros cenários, no
  arquivo cru e nas saídas já convertidas, e faz o mesmo com os achados.
- Cenário só conta se apareceu em todas as repetições. Tempo, memória e
  tamanho são a mediana das repetições.
