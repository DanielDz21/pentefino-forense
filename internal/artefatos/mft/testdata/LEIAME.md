# Dados de teste da $MFT

| Arquivo | Origem | Licença |
|---|---|---|
| `mft_ntfs3g_trecho.gz` | Primeiros 72 registros (73.728 bytes) da `$MFT` do volume de teste do próprio projeto, `internal/collector/testdata/ntfs/fragmentado.img.gz`, criado com `mkntfs` e `ntfs-3g` pelo `gerar.sh` daquela pasta. A `$MFT` foi extraída na forma em que está no disco (com as marcas de fixup) pelo leitor NTFS do coletor | Apache 2.0 (gerado pelo projeto) |

As datas esperadas em `mft_test.go` (`$STANDARD_INFORMATION` e `$FILE_NAME` dos
registros 5, 65 e 66) foram conferidas com o `ntfsinfo -v` do ntfs-3g sobre a
mesma imagem. Na `$MFT` inteira, as datas de criação e modificação do
`$FILE_NAME` e a criação do `$STANDARD_INFORMATION` de 393 registros (0 a 12,
64 a 400 e 7000 a 7200) bateram com o `ntfsinfo`, ao segundo, que é a precisão
que ele mostra.

O `ntfscat -i 0` não serve para gerar este arquivo: ele entrega os registros
já com os fixups aplicados, e o leitor espera a forma do disco, que é a que a
coleta grava.

No Windows, o workflow `conferencia.yml` compara a saída de
`pentefino interpretar -tipo mft` com as colunas `Created0x10`, `Created0x30` e
`LastModified0x30` do MFTECmd sobre a `$MFT` da própria máquina.
