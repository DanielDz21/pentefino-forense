# Autoridades raiz embutidas

Os arquivos `.pem` desta pasta entram no binário e são as autoridades em que
`pentefino verificar` confia ao conferir uma assinatura feita com certificado
ICP-Brasil. Outras raízes podem ser informadas na hora, com `-raizes`.

Cada certificado incluído aqui precisa ter, neste arquivo, a origem, a data em
que foi baixado e o SHA-256, conferido com o que o ITI publica.

| Arquivo | Autoridade | Validade | SHA-256 do certificado | Baixado em |
|---|---|---|---|---|
