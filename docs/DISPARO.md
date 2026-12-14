# Guia de disparo em massa

O jeito mais direto de coletar em várias máquinas é o
[`pentefino remoto`](REMOTO.md), que só precisa de SSH ou WinRM. Este guia é para
quando a organização já tem uma ferramenta de gestão e prefere (ou só pode)
disparar por ela.

Em todos os casos valem as mesmas regras:

1. **O binário não fica na máquina.** Ele roda de uma pasta temporária, apagada no fim, ou direto de um compartilhamento só de leitura.
2. **O pacote sai da máquina na mesma execução**: para uma pasta de rede só de gravação ou uma URL pré-assinada ([`-enviar`](ENVIO.md)), de preferência cifrado ([`-cifrar`](ASSINATURA.md#5-cifrar-o-pacote)).
3. **Quem disparou fica registrado**: `-disparado-por "Nome, por <ferramenta>"` vai para o manifesto e a cadeia de custódia.
4. `-silencioso` e `-analisar=false`: sem console e sem relatório na máquina investigada. O progresso fica em `coleta.log`, dentro do pacote.
5. Confira o hash do binário antes de distribuir (`SHA256SUMS` da release).

| Meio | Sistema | Situação |
|---|---|---|
| [Ansible](#ansible) | Linux | Testado a cada mudança (CI, 5 máquinas) |
| [PsExec](#psexec) | Windows | Receita, não testada em CI |
| [GPO](#gpo-tarefa-agendada-imediata) | Windows em domínio | Receita, não testada em CI |
| [Intune](#intune) | Windows gerenciado | Receita, não testada em CI |

## Ansible

O playbook [lab/disparo/pentefino.yml](../lab/disparo/pentefino.yml) cria a pasta
temporária, leva o coletor, coleta, traz o pacote para a estação (o `fetch`
confere o hash) e apaga a pasta num bloco `always`, isto é, mesmo se a coleta
falhar.

```bash
ansible-playbook -i inventario.ini lab/disparo/pentefino.yml \
  -e caso=INC-2027-001 -e responsavel="Ana" -e perfil=ransomware \
  -e cifrar=age1...
pentefino consolidar coletas/
```

Os pacotes ficam em `coletas/<máquina>/`. Variáveis: `binario` (padrão
`dist/pentefino_linux_amd64`), `destino` (padrão `coletas`), `perfil`, `cifrar`.

## PsExec

Para poucas máquinas Windows sem WinRM, com o compartilhamento administrativo
acessível. O `-c` copia o executável e o apaga ao terminar; `-s` executa como
SYSTEM.

```bat
psexec \\ws-fin-07,ws-fin-09 -s -c -f pentefino_windows_amd64.exe coletar ^
  -caso INC-2027-001 -responsavel "Ana" -perfil ransomware -silencioso -analisar=false ^
  -disparado-por "Ana, por PsExec" -cifrar age1... ^
  -saida C:\Windows\Temp\pentefino-saida -enviar "\\srv-ir\coletas$\INC-2027-001"
```

Depois, apague `C:\Windows\Temp\pentefino-saida` nas máquinas (o pacote cifrado
continua lá até isso): `psexec \\ws-fin-07 cmd /c rd /s /q C:\Windows\Temp\pentefino-saida`.
O PsExec deixa o serviço `PSEXESVC` registrado nos logs da máquina; anote isso
na custódia como efeito do próprio disparo.

## GPO (tarefa agendada imediata)

Para muitas máquinas de um domínio, sem abrir portas novas.

1. Publique o binário num compartilhamento **só de leitura** para `Computadores do domínio` (por exemplo `\\dominio\NETLOGON\ir\pentefino.exe`) e crie um compartilhamento **só de gravação** para os pacotes (`\\srv-ir\coletas$`: permissão de criar arquivos, sem listar nem ler).
2. Numa GPO vinculada à OU das máquinas: *Configuração do Computador > Preferências > Configurações do Painel de Controle > Tarefas Agendadas > Nova > Tarefa Imediata (Windows 7 ou superior)*.
3. Conta `NT AUTHORITY\SYSTEM`, "Executar com privilégios mais altos".
4. Ação: programa `\\dominio\NETLOGON\ir\pentefino.exe`, argumentos:

```text
coletar -caso INC-2027-001 -responsavel "Ana" -perfil ransomware -silencioso -analisar=false -disparado-por "Ana, por GPO" -cifrar age1... -saida C:\Windows\Temp\pentefino-saida -enviar \\srv-ir\coletas$\INC-2027-001
```

5. Depois da coleta, remova a GPO e apague `C:\Windows\Temp\pentefino-saida` com uma segunda tarefa imediata (`cmd /c rd /s /q ...`).

A tarefa roda no próximo ciclo de política (até 90 minutos, ou `gpupdate /force`).
A conta de computador é quem grava no compartilhamento: a permissão é para
`Computadores do domínio`.

## Intune

*Dispositivos > Scripts e correções > Scripts da plataforma > Adicionar (Windows 10 e posterior)*,
executando como sistema, em 64 bits. O script baixa o binário de um endereço da
organização, confere o hash, coleta e envia para uma URL pré-assinada com
`{arquivo}` (por exemplo um SAS de contêiner do Azure Blob, só com permissão de
criar):

```powershell
$url   = "https://conta.blob.core.windows.net/ferramentas/pentefino_windows_amd64.exe"
$hash  = "<sha256 do SHA256SUMS da release>"
$envio = "https://conta.blob.core.windows.net/coletas/{arquivo}?sv=...&sig=..."
$dir   = Join-Path $env:SystemRoot ("Temp\pentefino-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    $exe = Join-Path $dir "pentefino.exe"
    Invoke-WebRequest -Uri $url -OutFile $exe -UseBasicParsing
    if ((Get-FileHash $exe -Algorithm SHA256).Hash -ne $hash) { throw "hash do coletor não confere" }
    & $exe coletar -caso INC-2027-001 -responsavel "Ana" -perfil ransomware -silencioso -analisar=false `
        -disparado-por "Ana, por Intune" -cifrar age1... -saida (Join-Path $dir "saida") -enviar $envio
    exit $LASTEXITCODE
} finally {
    Remove-Item -Recurse -Force $dir
}
```

O script fica registrado no Intune com o conteúdo, inclusive a URL assinada:
dê a ela validade curta e permissão só de criação, e remova o script depois.
