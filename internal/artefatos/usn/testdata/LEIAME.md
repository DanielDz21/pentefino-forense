# Dados de teste do diário USN

| Arquivo | Origem | Licença |
|---|---|---|
| `J_server2022_trecho.gz` | Primeiros 393.216 bytes do `$J` da VM "APTSimulatorVM" (Windows Server 2022), pasta `Windows/NTFSArtifacts/J/Server2022` do [DFIR Artifact Museum](https://github.com/AndrewRathbun/DFIRArtifactMuseum) | MIT |
| `record.usn` | Registro USN avulso de `Windows/NTFSArtifacts/Usn` do mesmo acervo | MIT |

Os números esperados em `usn_test.go` (4.063 registros, 424 criações, 39
exclusões e 85 renomeações no trecho, além dos campos de registros escolhidos)
foram obtidos com um leitor independente de poucas linhas em Python
(`struct.unpack_from('<QQqQIIIIHH', ...)` sobre a estrutura USN_RECORD_V2
documentada pela Microsoft). No Windows, o workflow `conferencia.yml` compara
ainda a saída de `pentefino interpretar` com a do MFTECmd sobre o `$J` da
própria máquina.
