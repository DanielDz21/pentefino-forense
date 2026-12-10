# Como contribuir

Obrigado pelo interesse. Contribuições são bem-vindas, especialmente novos artefatos, regras de análise e relatos de uso em incidentes reais (sem dados sensíveis).

## Antes de começar

- Para mudanças grandes, abra uma issue descrevendo a ideia antes do código.
- Vulnerabilidades seguem a [política de segurança](SECURITY.md), nunca issue pública.
- O projeto é escrito em português: mensagens da ferramenta, documentação, nomes de arquivos da coleta e mensagens de commit.

## Acrescentar um artefato

Na maioria dos casos não é preciso escrever Go. Os artefatos ficam em [`definicoes/`](definicoes/), um arquivo YAML por sistema e fase da ordem de volatilidade. O formato está em [docs/DEFINICOES.md](docs/DEFINICOES.md).

1. Acrescente a definição no arquivo da fase certa.
2. Rode `go test ./internal/collector -run Referencia -atualizar` para atualizar a lista de referência e revise o diff em `internal/collector/testdata/`.
3. Se o artefato revela uma técnica de ataque, acrescente um cenário em [`lab/`](lab/) que prove isso.

## Regras para código

- `gofmt`, `go vet ./...` e `go test ./...` precisam passar. A CI roda tudo isso em Windows e Linux, além de uma coleta real e do laboratório de cenários.
- Dependência externa nova só com justificativa no PR: licença compatível com Apache 2.0, projeto mantido e versão fixada. Ela entra no [NOTICE](NOTICE).
- Leitores de formatos binários precisam de teste com arquivo real e de teste de fuzzing, e não podem entrar em pânico com entrada malformada.
- Todo leitor que interpreta artefatos (Prefetch, EVTX, registro) deve ter a saída conferida com uma ferramenta de referência da área, citada no PR.
- Nada de rede durante a coleta, exceto o que o usuário pedir explicitamente (carimbo do tempo, envio do pacote).

## Licença

Ao contribuir, você concorda que sua contribuição é licenciada sob a [Licença Apache 2.0](LICENSE).
