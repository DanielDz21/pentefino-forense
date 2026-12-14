# Releases: verificação, build reproduzível e SBOM

Cada release traz:

| Arquivo | O que é |
|---|---|
| `triagem_<sistema>_<arquitetura>[.exe]` | Os binários (Windows e Linux, amd64 e arm64) |
| `SHA256SUMS` | SHA-256 de cada binário e do SBOM |
| `SHA256SUMS.sig`, `SHA256SUMS.tsr` | Assinatura Ed25519 do `SHA256SUMS` com a chave de release e carimbo do tempo RFC 3161 |
| `pentefino-forense.cdx.json` | SBOM no formato CycloneDX 1.5 |

## Conferir o que você baixou

```sh
sha256sum -c SHA256SUMS --ignore-missing          # Linux
Get-FileHash pentefino_windows_amd64.exe            # Windows: compare com o SHA256SUMS
```

Para confirmar que o `SHA256SUMS` é o que o projeto publicou, verifique a
assinatura com a chave pública de release, publicada no repositório em
[`docs/chave_release_publica.pem`](chave_release_publica.pem). A impressão
digital dela é `76cd:1928:36db:7c0a:71aa:463c:9043:9cf2`; o `verificar` mostra a
da chave que assinou, e as duas têm de ser iguais:

```sh
pentefino verificar -chave-publica chave_release_publica.pem SHA256SUMS
```

```text
assinatura: válida, feita pela chave informada (76cd:1928:36db:7c0a:71aa:463c:9043:9cf2) em 2027-02-09T12:00:00Z
carimbo do tempo: o pacote existia em 2027-02-09T12:00:01Z UTC (TSA http://timestamp.digicert.com, ...)
RESULTADO: assinatura confere (arquivo avulso, sem manifesto de coleta)
```

Use para isso um `pentefino` em que você já confia: o de uma release anterior ou
um compilado por você. O caminho que não depende de confiar em ninguém é o
próximo.

## Reproduzir o build

O mesmo commit gera binários idênticos, byte a byte, em qualquer máquina e em
qualquer pasta. Assim, quem quiser pode provar que o binário da release saiu
do código publicado:

```sh
git clone https://github.com/DanielDz21/pentefino-forense.git && cd pentefino-forense
git checkout v1.0.0
./build.sh v1.0.0
diff dist/SHA256SUMS <(curl -sL https://github.com/DanielDz21/pentefino-forense/releases/download/v1.0.0/SHA256SUMS)
```

O que garante isso no `build.sh`: a versão do Go é a da linha `toolchain` do
`go.mod` (o comando `go` baixa essa versão se a instalada for outra); sem cgo;
`-trimpath` (sem caminhos locais); `-buildid=` e `-buildvcs=false` (sem
identificador de build nem dados do git); dependências com versão e hash
fixados no `go.sum`. As definições de artefatos e as regras Sigma embutidas têm
fim de linha fixado no `.gitattributes`.

A CI prova a cada mudança: compila duas vezes em pastas diferentes, no Linux e
no Windows, e compara os quatro resultados.

## SBOM

O `pentefino-forense.cdx.json` lista o que vai dentro dos binários: os módulos
Go, com a versão e o hash do `go.sum`, lidos do próprio binário compilado; a
biblioteca padrão do Go; e o pacote de regras Sigma embutido, com a licença
(DRL 1.1). Ele não leva data nem identificador aleatório: também é
reproduzível. Abra com qualquer ferramenta CycloneDX, por exemplo:

```sh
grype sbom:pentefino-forense.cdx.json        # vulnerabilidades conhecidas
cyclonedx validate --input-file pentefino-forense.cdx.json
```

## Para o mantenedor: a chave de release

Feito uma vez, antes da primeira release assinada:

1. Numa máquina de confiança: `pentefino chaves -saida chave-release`.
2. Guarde `pentefino_chave_privada.pem` fora do repositório (cofre de senhas) e
   cadastre o conteúdo dela no segredo `CHAVE_RELEASE` do repositório
   (Settings → Secrets and variables → Actions).
3. Copie `pentefino_chave_publica.pem` para `docs/chave_release_publica.pem`,
   faça o commit e divulgue a impressão digital (a que o `pentefino chaves`
   mostra) no README e na página da release.

Sem o segredo, o `release.yml` publica os binários, o SBOM e o `SHA256SUMS`,
avisa que não assinou e segue. Se a chave vazar: gere outra, troque o segredo
e o arquivo, e avise na release seguinte qual impressão digital deixou de valer.
