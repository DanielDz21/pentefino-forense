# Dados de teste do SRUM e do leitor ESE

| Arquivo | Origem | Licença |
|---|---|---|
| `SRUDB_win10.dat.gz` | `SRUDB.dat` inteiro (1.835.008 bytes, SHA-256 `fb3b913c8a94fae7d73f6d5641af9dd1a0040133744e07927082214a436d5c00`) da VM "APTSimulatorVM" (Windows 10), pasta `Windows/SRUM/Win10/APTSimulatorVM/Clean` do [DFIR Artifact Museum](https://github.com/AndrewRathbun/DFIRArtifactMuseum). É a variante "Clean": o banco foi fechado, sem alterações pendentes nos logs | MIT |
| `SRUDB_win11.dat.gz` | `SRUDB.dat` inteiro (655.360 bytes, SHA-256 `9df7fca0df8afac1a580471d43404d6e79f7a153ec2438fd72a6effdf848fe3b`) da máquina virtual limpa do laboratório (`lab/vm`), Windows 11 Enterprise 24H2 de avaliação, sem rede, copiado pela coleta em 14/12/2026. Páginas de 4 KiB, com a marca 0x1000 no contador de tags | gerado no laboratório do projeto |

O primeiro arquivo serve também aos testes de `internal/artefatos/ese`.

Os números esperados em `srum_test.go` e `ese_test.go` (14 tabelas, 714
identificadores, 96 amostras de rede com 30.915.348 bytes enviados e
2.411.566.640 recebidos, 562 amostras de aplicativo e os campos de registros
escolhidos) foram obtidos com a biblioteca
[dissect.esedb](https://github.com/fox-it/dissect.esedb) 3.18 (Fox-IT, Apache
2.0). O `lab/conferir_ese.py` repete a comparação valor por valor: os 100.640
valores das 14 tabelas saem iguais. O workflow `conferencia.yml` roda essa
comparação a cada alteração.

Os números do banco do Windows 11 (192 identificadores, nenhuma amostra de
rede, 45 de aplicativo e os totais de bytes) vêm do SrumECmd 2026.11.0 (Eric
Zimmerman) sobre o mesmo arquivo, dentro da máquina virtual. O
`lab/conferir_ez.py` repete essa comparação amostra por amostra.

Falta um banco real com amostras de rede conferido com o SrumECmd: as máquinas
do laboratório não têm rede, então a tabela de rede delas está vazia.
