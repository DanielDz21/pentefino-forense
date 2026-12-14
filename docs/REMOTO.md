# Coleta remota

O `pentefino remoto` coleta em várias máquinas a partir da estação da equipe,
sem instalar nada nelas: leva o binário para uma pasta temporária, confere o
SHA-256 dele na máquina, executa a coleta, traz o pacote conferindo o hash e
apaga a pasta. Linux por SSH; Windows por WinRM (ou por SSH, se a máquina tiver
o OpenSSH).

```bash
# três servidores Linux e duas estações Windows, cinco de cada vez
export PENTEFINO_SENHA='senha do adm das estações'      # só o WinRM precisa
pentefino remoto -caso INC-2027-001 -responsavel "Ana" -perfil ransomware -sudo \
  -cifrar chaves/pentefino_cifra_chave_publica.txt -saida coletas/ \
  ana@srv-web01 ana@srv-web02 ana@srv-bd01 \
  'winrm://EMPRESA\adm@ws-financeiro-07' 'winrm://EMPRESA\adm@ws-financeiro-09'

# ou com a lista num arquivo (uma máquina por linha; # começa comentário)
pentefino remoto -caso INC-2027-001 -responsavel "Ana" -alvos maquinas.txt -usuario ana -sudo
```

Formato de cada máquina: `[ssh://|winrm://][usuario@]maquina[:porta]`. Sem
prefixo é SSH (porta 22); WinRM usa HTTPS na porta 5986.

O resultado fica em `<saida>/<maquina>/`, um pacote por máquina, e o disparo
inteiro é registrado em `<saida>/remoto_<data>.json`: quem disparou, máquina,
como ela provou a identidade, SHA-256 do binário enviado, arquivos recebidos
com hash e o resultado da limpeza. O comando termina com erro se alguma
máquina falhar, mas as outras seguem.

## O que fica registrado

Cada coleta leva, no manifesto e na cadeia de custódia, a linha **Disparo
remoto**: nome do responsável, usuário e estação de onde partiu, transporte e
conta usada na máquina. É o elo entre a pessoa na estação da equipe e a coleta
feita lá.

## Linux (SSH)

- **Autenticação**: chave (`-chave-ssh`, o agente SSH ou `~/.ssh/id_*`). Senha, só pela variável `PENTEFINO_SENHA`, nunca pela linha de comando.
- **Identidade da máquina**: conferida no `known_hosts` (`-hosts-conhecidos`). Máquina desconhecida é recusada, a menos que se use `-aceitar-chave-nova`, que registra a chave. **Chave que mudou é sempre recusada**: pode ser reinstalação, pode ser interceptação.
- **Privilégio**: como root a coleta é completa. Com usuário comum, use `-sudo` (exige `sudo` sem senha para ele); sem isso a coleta roda sem privilégio e fica parcial, o que aparece no relatório.
- A pasta temporária é criada em `/var/tmp` (ou `/tmp`), com permissão só para o usuário.

## Windows (WinRM)

- HTTPS na porta 5986, com NTLM (conta local ou de domínio) ou Basic. Kerberos não é suportado: em domínio que só aceita Kerberos, use SSH.
- **Certificado**: validado pela cadeia do sistema. Para o certificado autoassinado, comum fora de domínio, informe a impressão esperada com `-winrm-impressao <sha256>`; o erro de validação mostra a impressão recebida, para conferir com a da máquina. `-winrm-sem-validar-certificado` existe só para laboratório.
- A conta precisa ser administradora. Conta local que não seja a `Administrador` embutida só entra elevada com `LocalAccountTokenFilterPolicy = 1`.
- Para ligar o WinRM com HTTPS numa máquina (como administrador):

```powershell
$c = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\LocalMachine\My
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $c.Thumbprint -Force
New-NetFirewallRule -DisplayName "WinRM HTTPS" -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow
# impressão para o -winrm-impressao
([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData)) -replace '-').ToLower()
```

## Opções

| Opção | Padrão | Para quê |
|---|---|---|
| `-caso`, `-responsavel`, `-perfil`, `-obs` | | Os mesmos do `coletar`, aplicados a todas as máquinas |
| `-cifrar` | | O pacote já sai cifrado de cada máquina (vai só o texto da chave pública) |
| `-chave`, `-tsa` | | Assina cada pacote nesta estação, ao chegar. A chave privada não vai para as máquinas. Não combina com `-cifrar` |
| `-alvos`, `-usuario` | | Arquivo com as máquinas e usuário padrão |
| `-paralelo` | 5 | Máquinas ao mesmo tempo |
| `-limite` | 2h | Tempo máximo por máquina |
| `-binarios` | pasta do executável | Onde estão `pentefino_linux_amd64`, `pentefino_windows_amd64.exe` etc. (os da release ou do `./build.sh`) |
| `-sudo` | desligado | Linux: executa com `sudo -n` |

## Consolidar o resultado

Com os pacotes na estação, o `consolidar` responde "por onde começo?":

```bash
pentefino consolidar -ioc indicadores.txt coletas/
```

Aceita a pasta de saída do `remoto` (procura os `.zip` nas subpastas), pastas
de coleta ou pacotes soltos. Pacote cifrado precisa ser aberto antes com
`pentefino decifrar`. Grava em `coletas/consolidado/`:

- `consolidado.html` e `consolidado.json`;
- o relatório individual de cada máquina, numa subpasta com o nome dela.

O consolidado traz quatro visões:

| Visão | O que mostra |
|---|---|
| **Máquinas por ordem de risco** | A nota de 0 a 100 de cada máquina (a mesma do relatório individual). No empate, vêm antes as que têm indicadores e mais itens raros de peso alto |
| **Itens raros** | Contas, serviços, tarefas, cron, chaves SSH, binários SUID, portas em escuta e demais itens do inventário que existem em **uma só máquina** entre as do mesmo sistema (até 10% delas, em frota grande). Nome da máquina, SIDs e GUIDs são desconsiderados na comparação |
| **Mapa do incidente** | Os logons que cada máquina registrou vindos de outra (`acessos.csv` de cada análise), cruzados: desenho de quem acessou quem, com a conta e a contagem; tabela das setas; contas que entraram em três máquinas ou mais em até uma hora; linha do tempo única de todas as máquinas, com filtro. O endereço vira nome de máquina quando bate com uma interface de uma coleta. Só aparece se houver acesso entre endereços diferentes |
| **Indicadores por máquina** | Cada indicador do arquivo `-ioc` e em quais máquinas apareceu |

Cuidados na leitura:

- **O mapa é hipótese de trabalho.** A seta prova que houve logon vindo daquele endereço, não quem estava no teclado; administração remota, backup e monitoramento desenham as mesmas setas. A ordem depende do relógio de cada máquina. Endereço interno que aparece como "não coletada: colete esta" é a próxima coleta a fazer. Endereços que só erraram a senha ficam juntos num nó, e só os 12 endereços não coletados mais antigos que conseguiram entrar são desenhados um a um (o resto vai agrupado; o `acessos.csv` de cada máquina tem todos). Com mais de 40 nós o desenho dá lugar à tabela. A estação de onde o `pentefino remoto` foi disparado também pode aparecer no mapa, como origem dos logons da própria coleta.

- Raro não é malicioso: um servidor com papel diferente dos outros terá itens só dele. É por onde começar a olhar, não a conclusão.
- A raridade só é calculada com pelo menos 3 máquinas do mesmo sistema.
- Compare coletas feitas com o mesmo perfil. O que um perfil não coleta parece raro nas máquinas coletadas com outro.

## Limites e cuidados

- A coleta remota altera a máquina um pouco mais que a local: há um login, uma pasta temporária e o binário gravado em disco por alguns minutos. Tudo isso fica documentado no relatório do disparo; a pasta é apagada (apagamento comum, não sobrescrita).
- Se a limpeza não puder ser confirmada (conexão caiu no fim), o relatório diz **NÃO CONFIRMADA** e mostra a pasta a apagar.
- Captura de RAM (`-memoria`) e definições da equipe (`-definicoes`) não são levadas pelo `remoto` nesta versão.
- O pacote volta pela mesma conexão. No WinRM a transferência é lenta para pacotes grandes; em perfil `completo`, prefira SSH ou colete com `-enviar` por outro meio de disparo.
- Uma conta com poder de administrador em muitas máquinas é um alvo: use conta dedicada à resposta a incidentes, com senha trocada depois do uso, e nunca a deixe em arquivo.
