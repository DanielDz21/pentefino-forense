# Disco montado e amostras

Duas opções do `coletar` para quem faz análise mais funda.

## Coletar de um disco montado (`-raiz`)

Para a máquina que já foi desligada, ou para uma imagem de disco. Monte o
sistema de arquivos **só para leitura** na máquina de análise e aponte a pasta:

```sh
sudo mount -o ro,noload /dev/sdb2 /mnt/caso          # disco Linux (ext4)
sudo mount -o ro -t ntfs3 /dev/sdb3 /mnt/caso        # disco Windows
sudo pentefino coletar -raiz /mnt/caso -caso INC-2027-001 -responsavel "Ana"
```

| Opção | Papel |
|---|---|
| `-raiz <pasta>` | Onde o disco está montado |
| `-so windows\|linux` | Sistema do disco. Por padrão é detectado (`Windows\System32` ou `/etc`) |
| `-host <nome>` | Nome da máquina de origem. Em disco Linux vem de `/etc/hostname`; sem isso fica `disco-montado` |

O pacote tem o mesmo desenho da coleta viva (`arquivos/etc/...`,
`arquivos/C/Windows/...`, `logs/evtx/...`, `registro/SYSTEM`), então `analisar`,
`exportar` e `interpretar` funcionam igual. Dá para analisar um disco de
Windows a partir de um Linux: variáveis como `%SystemRoot%` viram caminhos do
disco e os nomes casam sem diferenciar maiúsculas.

O que entra e o que fica de fora:

- **Entra** tudo que é arquivo: logs, EVTX, colmeias do registro (inclusive
  `NTUSER.DAT` e Amcache, que na máquina ligada exigem leitura bruta do NTFS),
  Prefetch, atalhos, Jump Lists, cron e os scripts que ele chama, listagem de
  pastas temporárias, bodyfile.
- **Fica de fora**, registrado no manifesto como ignorado e com o motivo:
  processos, conexões, sessões, saída de comandos e memória (exigem a máquina
  ligada); `$MFT`, `$LogFile` e diário USN (exigem o volume em modo bruto, que
  um ponto de montagem não dá).

O relatório abre com o aviso de que a coleta é de disco montado: ausência de
achado sobre o que estava em execução não quer dizer nada. O manifesto e a
cadeia de custódia registram a pasta de montagem e a máquina que fez a leitura.

**Links simbólicos.** Um link absoluto dentro do disco (`/etc/resolv.conf ->
/run/...`) é resolvido dentro do disco, nunca na máquina de análise, e `..`
não sobe além da raiz.

**Limites.** A ferramenta não monta nem abre imagem (E01, VMDK, dd): use o
sistema ou `ewfmount`/`qemu-nbd`. Ela não impede escrita: monte só para leitura
e, se a prova exigir, use bloqueador de escrita. As datas de acesso do disco só
ficam preservadas se a montagem for só para leitura. Só a unidade do sistema é
lida (tratada como `C:`).

## Copiar os arquivos suspeitos (`-amostras`)

Desligado por padrão, porque copia arquivo possivelmente malicioso.

```sh
pentefino chaves -cifragem -saida chaves/     # uma vez; a privada fica com a equipe
pentefino coletar -caso ... -responsavel ... -amostras chaves/pentefino_cifra_chave_publica.txt
```

Depois da análise, os arquivos apontados pelos achados de severidade **alta ou
crítica** (e que não estavam na linha de base) são copiados para um pacote à
parte, `<coleta>_amostras.zip.age`:

- **sempre cifrado** (formato age) com a chave pública informada; as cópias em
  claro só são apagadas depois de o pacote cifrado estar gravado e conferido;
- arquivos com nome neutro (`amostras/001.bin`), sem permissão de execução;
- `amostras.json` com o caminho original, SHA-256, tamanho, data, os achados
  que apontaram o arquivo e o hash do pacote principal;
- limite de 64 MB por arquivo e 512 MB no total; o que passar ou já não existir
  fica no manifesto com o motivo.

O pacote principal não muda: é selado antes da análise. Para abrir, em ambiente
isolado: `pentefino decifrar -chave <privada> <coleta>_amostras.zip.age`.

Achados que hoje apontam arquivo: processo rodando de pasta temporária ou com
executável apagado (copiado de `/proc/<pid>/exe`), executáveis em pasta
temporária, SUID fora do padrão, script chamado pelo cron, item na pasta de
inicialização do Windows. Funciona também com `-raiz`.

Quando a coleta captura a memória (`-memoria`, Linux ou Windows) e a análise
acha região privada com escrita e execução, o conteúdo dessas regiões também entra
no pacote, como `amostras/memoria_NNN.bin`: é o trecho injetado, que pode não
existir em arquivo nenhum do disco. No manifesto, o "caminho" dessas amostras
é o processo e a faixa de endereços.

**Limites.** O arquivo é copiado depois da coleta, então pode ter mudado ou
sumido nesse intervalo (fica registrado como ausente). Regras Sigma, IOC e
regras da equipe ainda não apontam arquivo. Copiar a amostra lê o arquivo e
altera a data de acesso dele na máquina viva.
