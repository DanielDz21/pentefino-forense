# Dados de teste do leitor de memória

Cada pasta é um recorte de uma imagem de memória de verdade, tirada de uma
máquina virtual de laboratório (QEMU, 256 MB) pelo `lab/memoria/gerar.sh`. A
máquina roda o kernel de uma distribuição e um initramfs com o BusyBox e o
programa `lab/memoria/alvo.c`, que cria os cenários: um processo com memória
anônima de escrita e execução (com um texto de marca dentro), um processo cujo
executável foi apagado, uma porta TCP em escuta, uma conexão estabelecida e
uma porta UDP. A máquina carrega três módulos do kernel: o `dummy`, da
distribuição, e dois de `lab/memoria/modulo`, um deles tirado da lista de
módulos.

| Pasta | Kernel | Origem do kernel | Particularidade |
|---|---|---|---|
| `ubuntu_5.15` | 5.15.0-208-generic | pacote `linux-image-virtual` do Ubuntu 22.04 | regiões de memória em lista encadeada (antes do 6.1) |
| `ubuntu_6.8` | 6.8.0-155-generic | Ubuntu 24.04 | regiões em árvore maple |
| `ubuntu_6.8_5niveis` | 6.8.0-155-generic | Ubuntu 24.04, processador emulado | tabela de páginas de 5 níveis |
| `ubuntu_7.0` | 7.0.0-48-generic | Ubuntu 26.04 | kernel mais novo conferido |

A imagem inteira tem 256 MB e o BTF, 6 a 7 MB. O que está aqui é um recorte,
feito por `TestGerarDadosDeTeste` (`gerar_test.go`):

- `ram.lime.gz`: imagem LiME só com as páginas de memória física que a leitura
  toca (165 a 201 páginas), cada sequência numa faixa. O conteúdo das páginas é
  o da máquina; o cabeçalho LiME é montado pelo gerador, porque a memória foi
  copiada pelo QEMU (`pmemsave`), não pelo AVML.
- `btf_vmlinux.gz`: BTF só com as estruturas que o leitor consulta e o que elas
  contêm por valor (algumas centenas de tipos de mais de 120 mil). Os ponteiros passam a
  apontar para `void`. O gerador confere que deslocamento e tamanho de todos os
  campos são iguais aos do BTF inteiro.
- `kallsyms.txt`: as 40 primeiras linhas do `/proc/kallsyms` e os símbolos que
  o leitor usa.
- `processos.txt`, `mapas.txt`, `proc_version`: a referência, gravada de dentro
  da máquina no mesmo instante (`/proc/PID/stat`, `comm`, `exe`, `status` e
  `/proc/PID/maps`). É contra ela que os testes comparam.
- `modulos.txt`, `sys_module.txt`, `proc_net_tcp.txt`, `sockets.txt`: também da
  máquina, no mesmo instante: `/proc/modules`, `ls /sys/module`,
  `/proc/net/tcp` e os descritores de soquete de `/proc/PID/fd`.

Nada aqui vem de máquina de uso real: não há dado pessoal. O kernel e o
BusyBox são software livre (GPL v2), distribuídos pelo Ubuntu; os recortes
contêm trechos de estruturas de dados do kernel em execução.

Para refazer (precisa de Docker; usa `/dev/kvm` se houver):

```sh
BASE=ubuntu:24.04 lab/memoria/gerar.sh /tmp/mem && tar -xf /tmp/mem/ref.tar -C /tmp/mem
PENTEFINO_MEMORIA_LAB=/tmp/mem go test ./internal/artefatos/memoria -run ConferirComAMaquina -v      # imagem inteira
PENTEFINO_MEMORIA_LAB=/tmp/mem PENTEFINO_MEMORIA_GRAVAR=ubuntu_6.8 go test ./internal/artefatos/memoria -run GerarDadosDeTeste -v
```

O Ubuntu 22.04 pede `DISCO=ide`; a variante de 5 níveis, `SEM_KVM=1`.

## Windows

`windows_2022_20348` vem da máquina de laboratório `lab/memoria/windows` (QEMU,
2 GB), com os cenários de `lab/vm/tarefas/memoria.ps1`: Windows Server 2022 Standard de avaliação, sem área de trabalho, kernel
10.0.20348.587, instalado do ISO do centro de avaliação da Microsoft
(`SERVER_EVAL_x64FRE_en-us.iso`, SHA-256
`3e4fa6d8507b554856fc9ca6079cc402df11a8b79344871669f0251535255325`). O recorte é
feito por `TestGerarDadosDeTesteWindows` (`gerar_win_test.go`):

- `ram.lime.gz`: as 2.095 páginas de memória física que a leitura toca (de 524
  mil), em formato LiME. O conteúdo das páginas é o da máquina.
- `ntkrnlmp_recorte.pdb.gz`: recorte do PDB público daquele kernel (identificação
  `D801A9AFC0FB7761380800F708633DEA1`, servidor de símbolos da Microsoft): os
  tipos que o perfil consulta (algumas centenas, de 10.506) e os três símbolos usados. Os
  registros de tipo são os originais, com os índices renumerados; o gerador
  confere que o perfil extraído do recorte é idêntico ao do PDB inteiro.
- `referencia.txt`: o que o próprio Windows informou no mesmo instante
  (`lab/vm/tarefas/memoria.ps1`): processos, módulos do processo de teste, o
  endereço da região injetada (8 KiB, com um texto de marca gravado dentro) e
  os módulos do kernel, com base e tamanho (linhas `DRIVER`, de
  `NtQuerySystemInformation`).
- `tirar_da_lista.json`: as duas trocas de 8 bytes que tiram um processo da
  lista do kernel, para os testes de processo escondido.
- `tirar_modulo.json`: as duas trocas de 8 bytes que tiram o `null.sys` da
  lista de módulos carregados, para os testes de módulo escondido. Um driver
  que se esconde de verdade não foi usado: exigiria carregar código sem
  assinatura no kernel da máquina de laboratório.

`windows_10_19045` e `windows_11_26100` vêm das máquinas limpas do laboratório
(`lab/vm`, instaladas com `SISTEMA=cliente LIMPA=1`), com os mesmos cinco
arquivos:

| Pasta | Sistema | ISO de avaliação (SHA-256) | Kernel e PDB | Páginas no recorte |
|---|---|---|---|---|
| `windows_10_19045` | Windows 10 Enterprise 22H2, 2 GB | `19045.2006.220908-0225.22h2_release_svc_refresh_CLIENTENTERPRISEEVAL_OEMRET_x64FRE_en-us.iso` (`ef7312733a9f5d7d51cfa04ac497671995674ca5e1058d5164d6028f0938d668`) | 10.0.19041.2006, `68A17FAF3012B7846079AEECDBE0A5831` | 5.927 |
| `windows_11_26100` | Windows 11 Enterprise 24H2, 4 GB | `26100.1742.240906-0331.ge_release_svc_refresh_CLIENTENTERPRISEEVAL_OEMRET_x64FRE_en-us.iso` (`755a90d43e826a74b9e1932a34788b898e028272439b777e5593dee8d53622ae`) | 10.0.26100.1742, `953A8DE880B0818C32DA2DEC1D79C2D91` | 19.109 |

As máquinas nunca tiveram rede nem dado pessoal. As páginas contêm trechos de
memória do Windows em execução (código e dados da Microsoft), usados aqui só
como dado de teste, na menor quantidade que faz os testes passarem.

O recorte do Windows 11 é o maior (11,5 MB compactado): a máquina tem 129
processos, e cada árvore de regiões espalha leituras por centenas de páginas.

```sh
# pasta de entrada: lab/vm/tarefas/memoria.ps1 e memoria.cmd com o nome tarefa.cmd
DESCARTAR=1 TECLAS=1 MEMORIA=1 lab/vm/rodar.sh <pasta da máquina instalada> <entrada> /tmp/win   # TECLAS=core no Server sem área de trabalho; MEM_MB=4096 no Windows 11
# e o ntkrnlmp.pdb do kernel em /tmp/win
PENTEFINO_MEMORIA_LAB_WIN=/tmp/win PENTEFINO_MEMORIA_GRAVAR=windows_2022_20348 go test ./internal/artefatos/memoria -run 'GerarDadosDeTesteWindows|TiradoDaLista' -v
```
