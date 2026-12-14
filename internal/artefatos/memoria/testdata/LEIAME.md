# Dados de teste do leitor de memória

Cada pasta é um recorte de uma imagem de memória de verdade, tirada de uma
máquina virtual de laboratório (QEMU, 256 MB) pelo `lab/memoria/gerar.sh`. A
máquina roda o kernel de uma distribuição e um initramfs com o BusyBox e o
programa `lab/memoria/alvo.c`, que cria os cenários: um processo com memória
anônima de escrita e execução e um processo cujo executável foi apagado.

| Pasta | Kernel | Origem do kernel | Particularidade |
|---|---|---|---|
| `ubuntu_5.15` | 5.15.0-208-generic | pacote `linux-image-virtual` do Ubuntu 22.04 | regiões de memória em lista encadeada (antes do 6.1) |
| `ubuntu_6.8` | 6.8.0-155-generic | Ubuntu 24.04 | regiões em árvore maple |
| `ubuntu_6.8_5niveis` | 6.8.0-155-generic | Ubuntu 24.04, processador emulado | tabela de páginas de 5 níveis |
| `ubuntu_7.0` | 7.0.0-48-generic | Ubuntu 26.04 | kernel mais novo conferido |

A imagem inteira tem 256 MB e o BTF, 6 a 7 MB. O que está aqui é um recorte,
feito por `TestGerarDadosDeTeste` (`gerar_test.go`):

- `ram.lime.gz`: imagem LiME só com as páginas de memória física que a leitura
  toca (120 a 150 páginas), cada sequência numa faixa. O conteúdo das páginas é
  o da máquina; o cabeçalho LiME é montado pelo gerador, porque a memória foi
  copiada pelo QEMU (`pmemsave`), não pelo AVML.
- `btf_vmlinux.gz`: BTF só com as estruturas que o leitor consulta e o que elas
  contêm por valor (350 a 410 tipos de mais de 120 mil). Os ponteiros passam a
  apontar para `void`. O gerador confere que deslocamento e tamanho de todos os
  campos são iguais aos do BTF inteiro.
- `kallsyms.txt`: as 40 primeiras linhas do `/proc/kallsyms` e os símbolos que
  o leitor usa.
- `processos.txt`, `mapas.txt`, `proc_version`: a referência, gravada de dentro
  da máquina no mesmo instante (`/proc/PID/stat`, `comm`, `exe`, `status` e
  `/proc/PID/maps`). É contra ela que os testes comparam.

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
