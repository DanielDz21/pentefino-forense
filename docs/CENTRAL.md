# Central: receber, conferir, analisar e avisar, sem digitar comando

Sem a central, depois da coleta alguém precisa receber o pacote e rodar
`verificar`, `decifrar`, `analisar`, `consolidar`, e então avisar a equipe. A
central é um processo que fica rodando na máquina da equipe e faz isso para
cada pacote que chega.

```sh
pentefino central -pasta /srv/pentefino \
  -escutar :8443 -tls-cert central.crt -tls-chave central.key \
  -token-arquivo tokens.txt -painel \
  -chave-cifragem chaves/pentefino_cifra_chave_privada.txt \
  -avisar https://hooks.exemplo/servico/XXXX
```

Nos coletores, nada muda além do destino do envio:

```sh
pentefino coletar -caso INC-1 -responsavel "Ana" -cifrar chave_publica.txt \
  -enviar 'https://central.exemplo:8443/receber/{arquivo}?token=<token>'
```

## O que ela faz com cada pacote

1. **Confere** o pacote com o `.sha256` que veio junto.
2. **Decifra**, se for `.zip.age`, com a chave de `-chave-cifragem`.
3. **Confere o selo**: todos os arquivos contra o manifesto e, se houver, a
   assinatura. Com `-chave-publica`, só aceita pacote assinado pela chave da
   equipe.
4. **Analisa**, com as mesmas opções do `analisar` (`-regras`, `-excecoes`,
   `-hashes-bons`, `-ioc`, `-sigma`, `-reputacao`). Se existir
   `<pasta>/bases/<máquina>.zip`, usa como linha de base.
5. **Refaz o consolidado** entre máquinas (o pacote mais recente de cada uma) e
   o índice `saida/index.html`.
6. **Avisa** por webhook, se o nível pedir.

Qualquer falha nos passos 1 a 3 manda o conjunto para a **quarentena**, com o
motivo num `MOTIVO.txt`, e gera aviso. Um pacote com problema não para a fila.
Os pacotes são tratados um de cada vez.

O **pacote de amostras** (`*_amostras.zip.age`) é guardado e **nunca
decifrado** pela central: são arquivos possivelmente maliciosos.

## Pastas

| Pasta | Conteúdo |
|---|---|
| `entrada/` | Onde os pacotes chegam (por HTTP ou copiados por outro meio) |
| `pacotes/` | Pacotes aceitos, com hash, assinatura e a versão decifrada |
| `saida/` | `index.html`, uma pasta `<coleta>_analise/` por pacote e `consolidado/` |
| `quarentena/` | O que falhou na conferência, com o motivo |
| `bases/` | Linhas de base, postas pela equipe: `<nome da máquina>.zip` |
| `estado.jsonl` | Um registro por pacote; é o que evita tratar duas vezes depois de reiniciar |

## Entrada pela pasta

Sem `-escutar`, a central só vigia `entrada/` (a cada `-intervalo`, padrão
15 s). Serve para um compartilhamento de rede e para o `coletar -enviar
<pasta>`. Um pacote só é tratado quando o `.sha256` chegou e nada do conjunto
mudou há `-espera` (padrão 20 s; aumente se a cópia for lenta). Pacote sem
`.sha256` por 30 minutos vai para a quarentena.

## Entrada por HTTP

`-escutar` aceita o mesmo `PUT` que o `coletar -enviar <url>` já faz.

- **Tokens.** `pentefino central -novo-token` gera um; ponha um por linha em
  `-token-arquivo`, com um rótulo depois (filial, lote de máquinas), que
  aparece no registro. Token errado recebe a mesma resposta de endereço
  inexistente.
- **TLS.** Informe `-tls-cert` e `-tls-chave`. Sem eles, a central só escuta em
  `127.0.0.1`; `-sem-tls` libera, para quando um proxy na frente faz o TLS.
- **Limites.** 8 GB por pacote (`-max-pacote-gb`), 1 MB para hash, assinatura
  e carimbo. Só são aceitos nomes de pacote e dos arquivos que o acompanham.
- **Reenvio.** O coletor repete o envio em caso de falha: o mesmo arquivo de
  novo é aceito; nome igual com conteúdo diferente é recusado (409).

Rotas: `PUT /receber/<arquivo>?token=...`, `GET /painel/` e `GET /saude`
(responde `ok`, sem autenticação, para monitoramento).

## Painel

Com `-painel`, os relatórios ficam em `https://<central>/painel/`, só para
leitura. O navegador pede usuário e senha: o usuário é livre e a senha é um
token. Não há edição, banco de dados nem contas.

## Avisos

`-avisar <url>` manda um `POST` com `{"text": "..."}` quando:

- um pacote analisado tem nível igual ou acima de `-avisar-a-partir` (padrão
  `alta`);
- um pacote vai para a quarentena ou não pôde ser analisado (sempre).

O texto traz máquina, caso, nível, nota de risco, veredito, os títulos dos três
achados mais graves e, com `-endereco-publico`, o link do relatório no painel.
Não leva conteúdo de evidência. `-avisar-campos` acrescenta o objeto `pentefino`
com os mesmos dados estruturados, para automação. A URL precisa ser `https://`
(ou a própria máquina). Webhook fora do ar não para a fila: são três
tentativas e o erro vai para o log.

## Como serviço (systemd)

```ini
[Unit]
Description=Central de triagem forense
After=network-online.target

[Service]
User=pentefino
ExecStart=/usr/local/bin/pentefino central -pasta /srv/pentefino -escutar :8443 \
  -tls-cert /etc/pentefino/central.crt -tls-chave /etc/pentefino/central.key \
  -token-arquivo /etc/pentefino/tokens.txt -painel \
  -chave-cifragem /etc/pentefino/cifra_privada.txt
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/srv/pentefino
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

Rode com um usuário próprio, sem privilégio. A chave privada de cifragem fica
legível só para ele: quem a lê abre todos os pacotes.

## O que a central não é, e limites

- **Não é SIEM nem EDR**, e não dispara coleta (isso é o `pentefino remoto`).
- **Um token dá acesso a tudo**: quem tem token envia pacotes e lê todos os
  relatórios do painel. Não há papéis nem usuários. Para separar equipes, use
  centrais separadas.
- **O token vai na URL** do envio, e por isso pode aparecer no log de um proxy
  intermediário. O recibo do coletor não o guarda.
- **Quem tem token é confiável.** Os limites são por arquivo; não há cota de
  disco nem limite de pacotes por token, e um pacote montado de propósito para
  ser pesado de analisar ocupa a fila. Monitore o disco de `<pasta>`.
- **O consolidado reanalisa** o pacote mais recente de cada máquina a cada
  rodada (até 200 máquinas). Com muitas máquinas, use `-sem-consolidar` e rode
  `pentefino consolidar` quando precisar.
- **A linha de base não é automática**: a equipe põe o `.zip` em `bases/`.
- **E-mail** não é enviado; use um webhook que repasse.
- O formato `{"text": ...}` é o que os webhooks de entrada de bate-papo
  costumam aceitar; a entrega real em Teams, Slack ou Mattermost não foi
  testada pela ferramenta. Se o seu serviço recusar campos extras, não use
  `-avisar-campos`.
