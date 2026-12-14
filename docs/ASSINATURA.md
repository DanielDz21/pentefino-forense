# Assinatura digital e carimbo do tempo

O hash SHA-256 prova que a evidência não mudou **depois** que o hash foi anotado. Ele não prova **quem** fez a coleta nem **quando** o pacote passou a existir. Para isso o Pente-fino Forense oferece duas camadas opcionais:

| Camada | O que prova | Como |
|---|---|---|
| **Assinatura Ed25519** | Que o pacote foi gerado ou recebido por quem tem a chave privada da equipe e não foi alterado desde então | `<pacote>.zip.sig` |
| **Carimbo do tempo RFC 3161** | Que o pacote já existia naquele instante, atestado por uma Autoridade de Carimbo do Tempo independente | `<pacote>.zip.tsr` |
| **Assinatura com certificado ICP-Brasil** | Autoria com presunção de veracidade jurídica (MP 2.200-2/2001), usando o certificado e-CPF ou e-CNPJ do responsável | `<pacote>.zip.p7s` e, no relatório técnico, a assinatura dentro do próprio PDF |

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

O certificado ICP-Brasil (e-CPF ou e-CNPJ) dá à assinatura presunção de veracidade perante terceiros: o art. 10, § 1º, da MP 2.200-2/2001 presume verdadeiras, em relação ao signatário, as declarações de documento assinado com certificado da ICP-Brasil. A assinatura Ed25519 da equipe continua valendo como controle interno (§ 2º do mesmo artigo: vale entre as partes que a aceitam); a do certificado é a que se apresenta a quem está de fora.

O Pente-fino assina com certificado do **tipo A1** (arquivo `.pfx` ou `.p12`). A senha do certificado vem da variável de ambiente `PENTEFINO_SENHA_CERT`, nunca da linha de comando:

```bash
export PENTEFINO_SENHA_CERT='...'        # no PowerShell: $env:PENTEFINO_SENHA_CERT = '...'

# na coleta: assina o pacote e o relatório técnico
pentefino coletar -caso INC-2027-001 -responsavel "Ana Souza" -certificado ana_ecpf.pfx -tsa padrao

# depois, na estação da equipe (pode combinar com -chave)
pentefino assinar -certificado ana_ecpf.pfx -tsa padrao PACOTE.zip
pentefino assinar -certificado ana_ecpf.pfx relatorio_tecnico.pdf      # grava relatorio_tecnico_assinado.pdf
pentefino analisar -certificado ana_ecpf.pfx PACOTE.zip                # o relatorio_tecnico.pdf já sai assinado
```

O que é gerado:

| Arquivo | Formato | Conteúdo |
|---|---|---|
| `<pacote>.zip.p7s` | CMS destacado, CAdES com a política AD-RB v2.3 da ICP-Brasil | Hash do pacote, certificado do titular e a cadeia que veio no `.pfx`, horário declarado e a identificação do certificado nos atributos assinados (`signingCertificateV2`) |
| `relatorio_tecnico.pdf` | PAdES (`ETSI.CAdES.detached`) com a política AD-RB v1.1 do PAdES | A mesma assinatura dentro do PDF, como atualização incremental: o conteúdo original não muda e qualquer leitor de PDF mostra o painel de assinatura |

Com `-tsa`, o carimbo do tempo vai **embutido** na assinatura (atributo `signatureTimeStampToken`), além do `.tsr` da assinatura Ed25519, se ela também for pedida. Para ter o carimbo de uma Autoridade de Carimbo do Tempo credenciada na ICP-Brasil, informe em `-tsa` a URL da ACT contratada (o serviço é pago).

### Verificar

```bash
pentefino verificar PACOTE.zip                          # confere também o .p7s, se existir
pentefino verificar relatorio_tecnico.pdf               # confere a assinatura do PDF
pentefino verificar -raizes minhas_raizes/ PACOTE.zip   # autoridades raiz a mais (PEM, .crt ou .cer)
```

O `verificar` informa: se o conteúdo é o que foi assinado, se a assinatura confere com o certificado, o titular, o emissor, e se o certificado chega a uma autoridade raiz confiável na data da assinatura. Num PDF, avisa também se algo foi acrescentado ao arquivo depois de assinar.

As autoridades raiz em que o `verificar` confia sem `-raizes` ficam embutidas no binário: a **AC Raiz Brasileira v5** e a **v10**, listadas com origem e SHA-256 em [internal/assinatura/raizes/LEIAME.md](../internal/assinatura/raizes/LEIAME.md). As outras raízes da ICP-Brasil (v4, v6, v7, v11, v12 e v13) não estão embutidas, porque o hash delas não pôde ser conferido numa segunda fonte. Se o seu certificado foi emitido debaixo de uma delas, o `verificar` responde que o certificado não chega a uma autoridade confiável: baixe a raiz no repositório da AC Raiz (<https://www.gov.br/iti/pt-br/assuntos/repositorio/repositorio-ac-raiz>), confira o hash com o ITI e informe-a em `-raizes`.

A assinatura também pode ser conferida fora do Pente-fino:

```bash
openssl cms -verify -binary -inform DER -in PACOTE.zip.p7s -content PACOTE.zip -CAfile cadeia_icp.pem -purpose any -out /dev/null
pdfsig relatorio_tecnico.pdf
```

e no **Validar do ITI** (<https://validar.iti.gov.br>), enviando o PDF ou o `.zip` com o `.p7s`.

### Limites

- **A3 não é suportado.** Certificado em token ou cartão exige o driver do fabricante (PKCS#11). Quem tem A3 assina o `.zip` e o PDF com o assinador do fornecedor ou com o Assinador do ITI, gerando CAdES destacado e PAdES; o `pentefino verificar` confere o resultado.
- **Política de assinatura.** Com certificado que declara política da ICP-Brasil, a assinatura leva o identificador da política AD-RB (referência básica): v2.3 no `.p7s` e v1.1 do PAdES no PDF, com o hash do arquivo oficial da política. Com outro certificado, sai no perfil básico, sem política. A conformidade com a política ainda não foi conferida no Validar do ITI com um certificado de verdade: antes de depender dessa validação, teste um arquivo assinado com o seu certificado. As políticas valem até 02/03/2029; depois disso o identificador precisa ser atualizado.
- **Revogação não é consultada.** O `verificar` confere a cadeia e o prazo de validade, não a lista de certificados revogados (LCR) nem o OCSP.
- **O carimbo embutido é conferido contra a assinatura, não contra a cadeia da autoridade de carimbo.** Para isso, use `openssl ts -verify` ou o validador do ITI.
- **Sem carimbo, o horário é o declarado** por quem assinou (relógio da máquina): não é prova de data.
- **PDF:** só os PDF gerados pelo Pente-fino são assinados (não é um assinador de PDF genérico), com uma assinatura por arquivo e sem carimbo visual na página.
- **Sigilo da chave:** o `.pfx` e a senha dão poder de assinar em nome do titular. Não leve o certificado para a máquina investigada: colete, e assine depois na estação da equipe com `pentefino assinar -certificado`.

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
