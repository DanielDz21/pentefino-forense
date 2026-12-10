# Arquivos wtmp e btmp de teste

`wtmp` e `btmp` foram gerados pelo `utmpdump -r` (util-linux, a ferramenta de
referência para esses arquivos) a partir de `wtmp.txt` e `btmp.txt`:

```sh
utmpdump -r < wtmp.txt > wtmp
utmpdump -r < btmp.txt > btmp
```

Os dados são fictícios (endereços das faixas de documentação). O teste
`TestConfereComUtmpdump` lê os binários e compara cada campo com o texto de
origem, que é também o que `utmpdump wtmp` imprime.
