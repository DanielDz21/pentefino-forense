# Arquivos Prefetch de teste

Os arquivos `.pf` vêm da pasta `Prefetch.Test/TestFiles` do projeto
[EricZimmerman/Prefetch](https://github.com/EricZimmerman/Prefetch) (licença MIT,
Copyright (c) 2016 Eric Zimmerman), base da ferramenta PECmd.

`esperado_pecmd.json` reúne os valores que os próprios testes daquele projeto
exigem (nome, hash, tamanho, última execução, número de execuções, volumes,
arquivos e diretórios), extraídos de `TestVersion*.cs` com horários
convertidos para UTC. O teste `TestConfereComPECmd` compara o leitor desta
ferramenta com esses valores.
