# Envio do pacote

Tirar o pacote do equipamento investigado é parte da coleta: quanto menos
tempo a evidência fica na máquina suspeita, melhor. O `pentefino` envia o pacote
de duas formas, ao final da coleta (`coletar -enviar`) ou depois
(`pentefino enviar`).

```bash
# ao final da coleta
pentefino coletar -caso INC-2027-001 -responsavel "Ana" -cifrar chave_publica.txt -enviar "<destino>"

# um pacote já coletado
pentefino enviar "<destino>" coletas/PACOTE.zip.age
```

Se o envio falhar, o pacote continua onde foi gravado e o comando termina
com erro, mostrando como repetir.

## URL pré-assinada (S3, MinIO, Azure Blob, GCS)

A equipe gera, na estação dela, uma URL que autoriza **gravar um objeto** por
tempo limitado. O equipamento investigado nunca recebe credencial do
armazenamento, só essa URL.

```bash
# AWS S3 e compatíveis (MinIO, SeaweedFS, Garage, Ceph), com boto3
python3 lab/s3_lab.py url casos/INC-2027-001/PACOTE.zip.age

# Azure Blob: SAS do contêiner com permissão de criar/gravar; {arquivo} vira o nome de cada arquivo
pentefino enviar "https://conta.blob.core.windows.net/coletas/{arquivo}?sv=...&sig=..." PACOTE.zip.age
```

- A URL de S3 e de GCS vale para **um objeto**: o `pentefino` manda o pacote e avisa que o `.sha256`, a assinatura e o carimbo ficaram ao lado dele. Quando o destino aceita vários nomes com a mesma autorização (SAS de contêiner do Azure, servidor da equipe), ponha `{arquivo}` no caminho e todos os arquivos do pacote são enviados.
- O envio é um `PUT` com `Content-MD5`: o próprio armazenamento recusa um corpo que chegou diferente. Quando ele devolve o MD5 como `ETag` (S3, MinIO, SeaweedFS), o `pentefino` compara com o do arquivo.
- Falha de rede, resposta 5xx, 408 ou 429: nova tentativa, com espera que dobra (2 s, 4 s, ... até 1 minuto), 8 vezes por padrão (`-tentativas`). Resposta 4xx (URL vencida, assinatura errada): erro imediato, sem repetir.
- Só `https://`. Um destino `http://` é recusado, a menos que se peça `-http` (`-enviar-http` no `coletar`), o que só faz sentido em laboratório.
- A parte da URL depois do `?` (a assinatura) não aparece na tela, no log nem no recibo.
- Proxy: valem as variáveis `HTTPS_PROXY` e `NO_PROXY`.

## Pasta de rede

```bash
pentefino enviar \\servidor\coletas\INC-2027-001 PACOTE.zip.age      # Windows
pentefino enviar /mnt/coletas/INC-2027-001 PACOTE.zip.age            # Linux
```

Copia o pacote e os arquivos que o acompanham com um nome provisório, relê
cada um do destino, compara o SHA-256 com o original e só então dá o nome
final. Não sobrescreve um arquivo diferente que já exista com o mesmo nome.

## Recibo

Cada envio grava `<pacote>.envio.json` ao lado do pacote, com destino (sem a
assinatura), tamanho, SHA-256, MD5, `ETag` devolvido, como foi feita a
conferência, número de tentativas e horários em UTC. Anexe-o ao registro de
custódia como a transferência do equipamento para o repositório da equipe.

## Recomendações

- Cifre antes de enviar (`-cifrar`): o armazenamento passa a guardar só o pacote cifrado.
- Dê à URL a menor validade que cubra a coleta e permissão só de gravação.
- No destino, ligue versionamento ou bloqueio de objeto (WORM), para que o pacote não possa ser trocado depois.
