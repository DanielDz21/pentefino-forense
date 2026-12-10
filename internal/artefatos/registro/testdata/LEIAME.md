# Dados de teste do registro

| Pasta | Origem | Licença |
|---|---|---|
| `shimcache/*.bin.gz` | Valores AppCompatCache brutos de `AppCompatCacheParserTest/TestFiles` do projeto [EricZimmerman/AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser) | MIT |
| `amcache/` | Amcache.hve (e logs .LOG1/.LOG2) da VM "APTSimulatorVM" (Windows 10) do [DFIR Artifact Museum](https://github.com/AndrewRathbun/DFIRArtifactMuseum), copiados dos testes do AmcacheParser | MIT |
| `win11/` | Hive SYSTEM (e logs) da VM "RathbunVM" (Windows 11) do DFIR Artifact Museum, copiados dos testes do AppCompatCacheParser | MIT |

Os números esperados nos testes (quantidade de entradas, entradas executadas,
caminhos e horários) são os mesmos exigidos pelos testes das ferramentas de
Eric Zimmerman (AppCompatCacheParser e AmcacheParser), de modo que o leitor
desta ferramenta fica conferido contra elas. O hive SYSTEM do Windows 11 e o
Amcache.hve estão "sujos": só chegam aos números esperados depois de aplicar
os logs de transação.
