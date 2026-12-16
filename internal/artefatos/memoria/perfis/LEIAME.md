# Perfis de símbolos do kernel do Windows

Cada arquivo `<identificação>.json` guarda o que a leitura da memória precisa
saber de uma compilação do kernel do Windows: o endereço de três símbolos e a
posição de 31 campos de estruturas. A identificação é a do PDB (GUID e idade),
a mesma que está gravada dentro do kernel na imagem de memória.

Os números saem do PDB público do `ntoskrnl.exe` daquela compilação, baixado do
servidor de símbolos da Microsoft (`https://msdl.microsoft.com/download/symbols`)
pelo `pentefino simbolos`. O PDB não fica no repositório: são dezenas de
megabytes e ele pertence à Microsoft; o perfil tem só os números.

Regra: um perfil só entra aqui depois de a leitura com ele bater com a lista de
processos e com a relação de módulos do kernel que o próprio Windows informou,
numa imagem de memória de verdade.

Perfil gerado por versão anterior do programa (sem a lista de módulos do
kernel) é recusado: gere de novo com `pentefino simbolos`.

| Arquivo | Windows | Kernel | Conferido com |
|---|---|---|---|
| `D801A9AFC0FB7761380800F708633DEA1.json` | Server 2022 (21H2) | 10.0.20348.587 | máquina de laboratório `lab/memoria/windows`, 14/12/2026; módulos do kernel em 16/12/2026 |
| `68A17FAF3012B7846079AEECDBE0A5831.json` | 10 Enterprise 22H2 | 10.0.19041.2006 | máquina de laboratório `lab/memoria/windows` (`SISTEMA=cliente`), 14/12/2026; módulos do kernel em 16/12/2026 |
| `953A8DE880B0818C32DA2DEC1D79C2D91.json` | 11 Enterprise 24H2 | 10.0.26100.1742 | máquina de laboratório `lab/memoria/windows` (`SISTEMA=cliente`, 4 GB), 14/12/2026; módulos do kernel em 16/12/2026 |

Para outra compilação, a equipe gera o perfil na máquina de análise:

```sh
pentefino simbolos -saida simbolos <pacote ou imagem>
pentefino analisar -simbolos simbolos <pacote>
```
