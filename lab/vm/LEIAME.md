# Laboratório Windows em máquina virtual

Roda dentro de um Windows de verdade, na máquina de desenvolvimento, o que a
CI rodaria num runner Windows: o roteiro do laboratório (`lab/ROTEIRO.md`) e os
testes do Go. Precisa de Docker e de `/dev/kvm`. As máquinas não têm acesso à
rede: no máximo uma placa isolada, que não alcança nada fora delas.

## As peças

| Arquivo | Papel |
|---|---|
| `lab/memoria/windows/gerar.sh` | Instala o Windows a partir do ISO de avaliação. Com `LIMPA=1` a máquina fica sem nenhum roteiro de logon: é a máquina limpa |
| `rodar.sh`, `vm.py` | Sobe uma máquina instalada com uma pasta de entrada (vira um CD) e um volume de saída, espera a tarefa e traz o resultado |
| `tarefas/laboratorio.cmd` | Coleta de base, simulação dos cenários, coleta rápida e completa |
| `conferir.sh` | Fora da máquina: integridade dos pacotes, cenários vistos, máquina limpa sem alerta alto, regras esperadas |
| `preparar_gotest.sh`, `tarefas/gotest.cmd` | `go vet` e `go test ./...` dentro do Windows, com as dependências em `vendor/` |
| `preparar_conferencia.sh`, `tarefas/conferencia.cmd`, `tarefas/conferencia.ps1` | Conferência dos leitores com as ferramentas de Eric Zimmerman dentro do Windows; a comparação é feita fora, por `lab/conferir_ez.py` |
| `tarefas/contencao.cmd`, `tarefas/contencao.ps1` | Prova do `pentefino conter`: isola a rede, bloqueia uma conta, suspende um processo, confere cada efeito e desfaz. A pasta de entrada leva `pentefino.exe`, `contencao.ps1` e `contencao.cmd` com o nome `tarefa.cmd`; o resultado sai em `contencao.txt`. Rode com `DESCARTAR=1 REDE=isolada` |
| `tarefas/memoria.cmd`, `tarefas/memoria.ps1` | Imagem de memória para o leitor próprio (`internal/artefatos/memoria`): cria os cenários (processo com região injetada de conteúdo conhecido, processo limpo), manda pela serial o que o Windows informa (processos, módulos do processo de teste, módulos do kernel) e avisa; com `MEMORIA=1` o `vm.py` para a máquina e copia a memória (`ram.bruta`, com `referencia.txt`). Com o `pentefino.exe` na pasta de entrada, faz antes uma coleta de verdade, para comparar o que a coleta listou com a memória. No Server sem área de trabalho use `TECLAS=core` |
| `tarefas/laboratorio.ps1`, `tarefas/gancho.ps1` | Variante para a máquina do laboratório de memória, que tem roteiro de logon em PowerShell. Não serve de máquina limpa: o roteiro fica nos logs dela |

## Do zero

```sh
W=~/.cache/pentefino-lab/win          # onde ficam os discos (uns 11 a 14 GB cada)

# 1. máquina limpa (10 a 20 minutos; o ISO pode ser apagado depois)
LIMPA=1 SISTEMA=cliente DISCO_GB=40 lab/memoria/windows/gerar.sh <ISO do Windows 10> $W/limpa10 /tmp/inst10
LIMPA=1 SISTEMA=cliente DISCO_GB=64 MEM_MB=4096 lab/memoria/windows/gerar.sh <ISO do Windows 11> $W/limpa11 /tmp/inst11

# 2. roteiro do laboratório (uns 20 minutos por máquina)
mkdir -p /tmp/ent/lab && cp -r lab/windows /tmp/ent/lab/ && cp lab/vm/tarefas/laboratorio.cmd /tmp/ent/tarefa.cmd
GOOS=windows go build -o /tmp/ent/pentefino.exe ./cmd/pentefino && go build -o /tmp/pentefino ./cmd/pentefino
DESCARTAR=1 TECLAS=1 REDE=isolada lab/vm/rodar.sh $W/limpa10 /tmp/ent /tmp/lab10
lab/vm/conferir.sh /tmp/pentefino /tmp/lab10

# 3. testes do Go dentro do Windows (uns 3 minutos)
lab/vm/preparar_gotest.sh go1.26.12.windows-amd64.zip /tmp/entgo
DESCARTAR=1 TECLAS=1 REDE=isolada MEM_MB=4096 SAIDA_MB=200 lab/vm/rodar.sh $W/limpa10 /tmp/entgo /tmp/go10
cat /tmp/go10/gotest.txt

# 4. conferência com as ferramentas de Eric Zimmerman (uns 10 minutos)
#    a pasta dos zips tem as oito ferramentas (download.ericzimmermanstools.com/net9)
#    e dotnet-runtime-win-x64.zip (runtime do .NET 10 para Windows x64)
lab/vm/preparar_conferencia.sh $W/ez /tmp/entez
DESCARTAR=1 TECLAS=1 REDE=isolada MEM_MB=4096 lab/vm/rodar.sh $W/limpa10 /tmp/entez /tmp/ez10
PENTEFINO_MFT=/tmp/ez10/MFT python3 lab/conferir_ez.py /tmp/ez10/ezout /tmp/ez10/nosso
```

`DESCARTAR=1` faz o disco voltar ao que era quando a máquina desliga: é o
"voltar ao snapshot limpo" do roteiro. `TECLAS=1` existe porque a máquina
limpa não tem nada que inicie a tarefa: o `vm.py` digita na caixa Executar do
Windows o comando que chama o `tarefa.cmd` do CD, e repete até a tarefa avisar
pela porta serial que começou. O Windows 11 pede `MEM_MB=4096`.

Às vezes a tarefa não começa: o Windows abre o painel "Redes" (a pergunta se o
computador pode ser encontrado na rede), o painel fica com o teclado e as seis
tentativas de digitar se perdem. Visto em 17/12 numa de oito inicializações do
Windows 10. Reconhece-se pelo `console.txt` vazio e pelo painel em `tela.ppm`;
basta repetir a rodada.

O volume de saída é um disco USB 3 (controlador xHCI) em FAT32, com o rótulo
`SAIDA`. Não troque por `-usb` puro: o QEMU cria um controlador USB 1.1, o
volume grava perto de 1 MB por segundo e qualquer medida de tempo de coleta
passa a medir só a gravação.

## O que a máquina virtual não prova

- W10 (consulta DNS): sem servidor que responda, o Windows não guarda a
  consulta no cache. W14 pede Python na máquina e W18, uma segunda máquina.
- Captura de memória com o WinPmem, duplo clique com UAC (a conta do
  laboratório tem o UAC desligado), conta de domínio, disco físico.
- Máquina com meses de uso: a máquina limpa tem menos de uma hora de vida, o
  que esconde falso positivo de programa instalado e de uso real.
