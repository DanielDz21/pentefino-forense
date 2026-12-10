# Amostras de EVTX para testes

Os arquivos `*.evtx.gz` vêm do repositório de testes do projeto
[omerbenamram/evtx](https://github.com/omerbenamram/evtx) (pasta `samples/`,
licença MIT ou Apache 2.0, à escolha), comprimidos com gzip:

| Arquivo aqui | Original |
|---|---|
| new-user-security.evtx.gz | samples/new-user-security.evtx |
| Application_no_crc32.evtx.gz | samples/Application_no_crc32.evtx |
| post-Security.evtx.gz | samples/post-Security.evtx |
| sample_with_a_bad_chunk_magic.evtx.gz | samples/sample_with_a_bad_chunk_magic.evtx |

Os arquivos `*.json` são a saída esperada (um evento por linha), gerada por
`go test ./internal/artefatos/evtx -run TestReferencia -atualizar`. Antes de
gerar, a saída foi conferida campo a campo com o python-evtx 0.8.1; as únicas
diferenças são de formatação (hexadecimal sem zeros à esquerda, booleanos e
datas como o Visualizador de Eventos do Windows mostra).
