# Bancos SQLite de teste

| Arquivo | Origem | Licença |
|---|---|---|
| `basico.db.gz`, `pagina512.db.gz`, `pagina65536.db.gz`, `utf16.db.gz`, `wal.db.gz`, `wal.db-wal.gz` | Gerados por `gerar.py` com o SQLite da biblioteca padrão do Python | Apache 2.0 (deste projeto) |
| `Windows-usn.db.gz`, `Windows-usn.db-wal.gz` | Banco do índice de pesquisa do Windows 11 (VM "RathbunVM2", `Windows/WindowsSearchDB/.../postBrowsingAndDownloadWithIdleTime`) do [DFIR Artifact Museum](https://github.com/AndrewRathbun/DFIRArtifactMuseum) | MIT |
| `esperado.json.gz` | Conteúdo de cada banco lido pelo próprio SQLite (`gerar.py`) | |

O teste `TestConfereComOSQLite` compara o leitor desta ferramenta com o
SQLite, linha a linha e valor a valor: páginas de 512 a 65.536 bytes, texto
UTF-8 e UTF-16, registros com páginas de transbordo, inteiros de todos os
tamanhos, coluna acrescentada com valor padrão e banco em modo WAL copiado
com a conexão aberta. Para refazer os arquivos:

```sh
python3 gerar.py <pasta com Windows-usn.db e Windows-usn.db-wal>
```
