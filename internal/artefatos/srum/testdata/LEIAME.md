# Dados de teste do SRUM e do leitor ESE

| Arquivo | Origem | Licença |
|---|---|---|
| `SRUDB_win10.dat.gz` | `SRUDB.dat` inteiro (1.835.008 bytes, SHA-256 `fb3b913c8a94fae7d73f6d5641af9dd1a0040133744e07927082214a436d5c00`) da VM "APTSimulatorVM" (Windows 10), pasta `Windows/SRUM/Win10/APTSimulatorVM/Clean` do [DFIR Artifact Museum](https://github.com/AndrewRathbun/DFIRArtifactMuseum). É a variante "Clean": o banco foi fechado, sem alterações pendentes nos logs | MIT |

O mesmo arquivo serve aos testes de `internal/artefatos/ese`.

Os números esperados em `srum_test.go` e `ese_test.go` (14 tabelas, 714
identificadores, 96 amostras de rede com 30.915.348 bytes enviados e
2.411.566.640 recebidos, 562 amostras de aplicativo e os campos de registros
escolhidos) foram obtidos com a biblioteca
[dissect.esedb](https://github.com/fox-it/dissect.esedb) 3.18 (Fox-IT, Apache
2.0). O `lab/conferir_ese.py` repete a comparação valor por valor: os 100.640
valores das 14 tabelas saem iguais. O workflow `conferencia.yml` roda essa
comparação a cada alteração.

Falta conferir com o SrumECmd (Eric Zimmerman) num Windows, sobre o
`SRUDB.dat` da própria máquina, e com um banco de Windows 11.
