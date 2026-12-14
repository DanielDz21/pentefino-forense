# Assinatura digital e carimbo do tempo

O hash SHA-256 prova que a evidência não mudou **depois** que o hash foi anotado. Ele não prova **quem** fez a coleta nem **quando** o pacote passou a existir. Para isso o Pente-fino Forense oferece duas camadas opcionais:

| Camada | O que prova | Como |
|---|---|---|
| **Assinatura Ed25519** | Que o pacote foi gerado ou recebido por quem tem a chave privada da equipe e não foi alterado desde então | `<pacote>.zip.sig` |
| **Carimbo do tempo RFC 3161** | Que o pacote já existia naquele instante, atestado por uma Autoridade de Carimbo do Tempo independente | `<pacote>.zip.tsr` |
| **Assinatura ICP-Brasil** (opcional, externa) | Autoria com presunção de veracidade jurídica (MP 2.200-2/2001), usando o certificado e-CPF ou e-CNPJ do responsável | `<pacote>.zip.p7s` |

## 1. Gerar o par de chaves da equipe (uma vez)

```bash
pentefino chaves -saida chaves/
```

Isso cria `pentefino_chave_privada.pem` (guarde em cofre de senhas ou mídia protegida) e `pentefino_chave_publica.pem` (pode ser distribuída). Anote a **impressão digital** exibida: é ela que identifica a chave em relatórios e no registro de custódia.

## 2. Assinar

Na própria coleta:

```bash
pentefino coletar -caso INC-2027-001 -responsavel "Daniel" -saida E:\coletas -chave E:\chaves\pentefino_chave_privada.pem -tsa padrao
```

Ou depois, na estação do analista, o que evita levar a chave privada ao equipamento investigado:

```bash
pentefino assinar -chave chaves/pentefino_chave_privada.pem -tsa padrao -responsavel "Daniel" coletas/PACOTE.zip
```

`-tsa padrao` usa a TSA pública da DigiCert (`http://timestamp.digicert.com`). Outras opções gratuitas: `https://freetsa.org/tsr` e `http://timestamp.sectigo.com`. O carimbo exige acesso à internet; sem ele, omita `-tsa` e carimbe depois com `pentefino assinar`.

Só o **hash** do pacote é enviado à TSA. Nenhum conteúdo da evidência sai da máquina.

## 3. Verificar

```bash
pentefino verificar -chave-publica chaves/pentefino_chave_publica.pem coletas/PACOTE.zip
```

```text
pacote: hash confere com PACOTE.zip.sha256
assinatura: válida, feita pela chave informada (ce7f:9f84:cd99:f48a:3535:087a:e1a2:9e75) em 2027-01-15T12:01:10Z
carimbo do tempo: o pacote existia em 2027-01-15T12:01:11Z UTC (TSA http://timestamp.digicert.com, série 1234...)
RESULTADO: íntegro, todos os hashes conferem
```

O `pentefino` confere se o carimbo corresponde ao hash do pacote. Para validar também a cadeia de certificados da TSA, use o OpenSSL:

```bash
openssl ts -verify -token_in -in PACOTE.zip.tsr -data PACOTE.zip -CAfile cadeia_da_tsa.pem
```

## 4. Assinatura com certificado ICP-Brasil

O certificado ICP-Brasil (e-CPF ou e-CNPJ, tipo A1 em arquivo `.pfx`) dá à assinatura presunção de veracidade perante terceiros. Como o formato exigido é CAdES (CMS), a assinatura é feita com o OpenSSL 3.0 ou superior, a partir do pacote gerado pelo pentefino-forense:

```bash
# 1. Extrair certificado e chave do .pfx (pede a senha do certificado)
openssl pkcs12 -in meu_ecpf.pfx -clcerts -nokeys -out cert.pem
openssl pkcs12 -in meu_ecpf.pfx -nocerts -out chave.pem

# 2. Assinar o pacote no formato CAdES-BES destacado (.p7s)
openssl cms -sign -binary -cades -md sha256 -in PACOTE.zip -signer cert.pem -inkey chave.pem -outform DER -out PACOTE.zip.p7s

# 3. Apagar a chave extraída
shred -u chave.pem   # no Windows: cipher /w ou exclusão segura equivalente
```

A assinatura pode ser conferida no **Verificador de Conformidade do ITI** (<https://verificador.iti.gov.br>), enviando o `.zip` e o `.p7s`. Certificados A3 (token ou cartão) podem assinar o mesmo arquivo com o assinador do próprio fornecedor, desde que gere CAdES destacado.

Para ter também o carimbo de uma ACT credenciada na ICP-Brasil, informe a URL da ACT contratada em `-tsa`.

## 5. Cifrar o pacote

A assinatura prova quem fez a coleta e que ela não mudou; ela não esconde o
conteúdo. Quando o pacote vai ficar no equipamento investigado, numa pasta de
rede ou num armazenamento de terceiros, cifre-o com a chave pública da equipe:

```bash
# uma vez: a privada fica com a equipe, a pública vai com o coletor
pentefino chaves -cifragem -saida chaves/

# na coleta (pode combinar com -chave e -tsa: a assinatura é feita antes de cifrar)
pentefino coletar -caso INC-2027-001 -responsavel "Daniel" -saida E:\coletas -cifrar E:\chaves\pentefino_cifra_chave_publica.txt

# na estação da equipe
pentefino decifrar -chave chaves/pentefino_cifra_chave_privada.txt coletas/PACOTE.zip.age
pentefino verificar -chave-publica chaves/pentefino_chave_publica.pem coletas/PACOTE.zip
```

- O resultado é `PACOTE.zip.age`, com `PACOTE.zip.age.sha256` para conferir a transferência. O `.sha256`, o `.sig` e o `.tsr` do pacote original continuam ao lado: são eles que o `decifrar` e o `verificar` usam depois.
- A pasta da coleta e o `.zip` em claro são apagados depois que o pacote cifrado é gravado e relido. O apagamento é o comum do sistema de arquivos, não uma sobrescrita: em disco do próprio equipamento, o conteúdo pode ser recuperável por ferramenta forense. Prefira gravar em mídia da equipe.
- O relatório de análise ficaria em claro ao lado do pacote, por isso não é gerado com `-cifrar`, a menos que `-analisar` seja pedido. Gere-o depois de decifrar, com `pentefino analisar`.
- `-cifrar` aceita várias chaves (separadas por vírgula ou uma por linha no arquivo): qualquer uma das privadas abre.
- O formato é o [age](https://age-encryption.org/v1) com chaves X25519. O pacote também abre com `age --decrypt -i chave_privada.txt`, sem depender desta ferramenta.
- Quem perde a chave privada perde o acesso aos pacotes. Guarde uma cópia fora da estação de trabalho.

## 6. Onde registrar

Anote no formulário de cadeia de custódia: o SHA-256 do pacote, a impressão digital da chave que assinou e o horário do carimbo do tempo. Guarde `.zip`, `.sha256`, `.sig`, `.tsr` e, se houver, `.p7s` juntos.
