# Autoridades raiz embutidas

Os arquivos `.pem` desta pasta entram no binário e são as autoridades em que
`pentefino verificar` confia ao conferir uma assinatura feita com certificado
ICP-Brasil. Outras raízes podem ser informadas na hora, com `-raizes`.

Cada certificado incluído aqui precisa ter, neste arquivo, a origem, a data em
que foi baixado e o SHA-256, conferido com o que o ITI publica.

| Arquivo | Autoridade | Validade | SHA-256 do certificado | Baixado em |
|---|---|---|---|---|
| `icp_brasil_v5.pem` | Autoridade Certificadora Raiz Brasileira v5 | até 02/03/2029 | `caa53fc6091c6951887c976e378f6ef89aa6377c55d97b6475422b71ed7e9b17` | 14/12/2026 |
| `icp_brasil_v10.pem` | Autoridade Certificadora Raiz Brasileira v10 | até 01/07/2032 | `6e0bff069a26994c15de2c4888cc54af84882e5495b7fbf66be9ccffec7489f6` | 14/12/2026 |

Origem: `http://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv5.crt` e
`ICP-Brasilv10.crt`, os endereços listados no repositório da AC Raiz
(<https://www.gov.br/iti/pt-br/assuntos/repositorio/repositorio-ac-raiz>). O
servidor `acraiz.icpbrasil.gov.br` não completou a conexão TLS, então os
arquivos vieram por HTTP e o SHA-256 de cada um foi conferido numa fonte
independente: a lista pública de raízes aceitas pela Microsoft (CCADB,
`IncludedCACertificateReportForMSFTCSV`), baixada por HTTPS.

## O que ficou de fora

O repositório da AC Raiz lista também as raízes v4, v6, v7, v11, v12 e v13.
Elas não foram embutidas porque o hash não pôde ser conferido numa segunda
fonte. Certificado emitido debaixo de uma delas é conferido com
`pentefino verificar -raizes`, depois de baixar a raiz e conferir o hash com o
ITI. SHA-256 dos arquivos baixados em 14/12/2026 (por HTTP, sem conferência
independente; servem para comparar, não para confiar):

| Raiz | Validade | SHA-256 |
|---|---|---|
| v4 | até 23/04/2035 | `f0c15afd258fb674e7a96e1a50ff873149364b9ec70d4d93c7a9f1eb6060d020` |
| v6 | até 28/12/2038 | `3bdb9b509352f1d3d71c2bf64d9a38a4e6cebda27809d77f7ac476cbde6e314a` |
| v7 | até 28/12/2038 | `5657e70580eb678983f3ed7dfce091d84cae6549389a47fccda8d0e4dc2cf576` |
| v11 | até 01/07/2032 | `1406710058180fa4081aab3f246f1702429c552a11fa3143b84c88cb3ab8e5e7` |
| v12 | até 22/10/2037 | `d8478e37ce19c690cf657381e68fe600e4e1a042536830f06847e03e554c4b01` |
| v13 | até 14/02/2045 | `2b07d0bc02c4a6e0478ed22d0d99e8f97e1827b269097696a7feb6aad30c3ac8` |

## Políticas de assinatura

Os identificadores de política usados na assinatura (`icp.go`, `politicaCAdES`
e `politicaPAdES`) trazem o SHA-256 do arquivo da política, baixado em
14/12/2026 de `http://politicas.icpbrasil.gov.br/` e presente também na lista
de políticas aprovadas (`LPA_CAdES.der` e `LPA_PAdES.der`) do mesmo endereço:

| Política | OID | Arquivo | SHA-256 |
|---|---|---|---|
| AD-RB, CAdES, v2.3 | 2.16.76.1.7.1.1.2.3 | `PA_AD_RB_v2_3.der` | `e98bc76b0149e632cd639de76682ee72d97f927c255c28b04a3dbcfec632285f` |
| AD-RB, PAdES, v1.1 | 2.16.76.1.7.1.11.1.1 | `PA_PAdES_AD_RB_v1_1.der` | `95752d26ca974d46675ae7fb787b606a71ea941f26b59f6b6a321f97d63b9cb1` |
