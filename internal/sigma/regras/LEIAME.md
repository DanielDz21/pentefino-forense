# Pacote de regras Sigma embutido

`sigmahq.zip` contém regras do projeto [SigmaHQ](https://github.com/SigmaHQ/sigma),
sem nenhuma alteração, distribuídas sob a
[Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License)
(texto em `LICENSE.Detection.Rules.md`, também incluído dentro do zip).

Seleção: regras de `rules/windows` com status `stable` ou `test` e nível
`medium`, `high` ou `critical` que o motor da ferramenta consegue compilar.
O commit de origem está no arquivo `VERSAO` dentro do zip.

Conforme a DRL 1.1, cada detecção mostrada pela ferramenta (relatório HTML,
JSON e CSV) identifica o autor da regra (campo `author`) e o caminho da regra
no repositório SigmaHQ.

Para atualizar:

    git clone --depth 1 https://github.com/SigmaHQ/sigma /tmp/sigma
    cd internal/sigma && go run gerar_pacote.go /tmp/sigma
