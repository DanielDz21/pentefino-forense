# Prova do "pentefino conter" dentro do Windows (lab/vm): isolamento de rede
# pelo Firewall, bloqueio de conta local e suspensao de processo, e o desfazer
# de cada um. Texto sem acento de proposito: o PowerShell 5.1 le o arquivo na
# pagina de codigo da maquina. Chamado por contencao.cmd; rode com DESCARTAR=1.
param([string]$Pf, [string]$S)
$ErrorActionPreference = 'Continue'
$script:falhas = 0
function Confere($texto, $tem, $esperado) {
  if ("$tem" -eq "$esperado") { "  ok      ${texto}: $tem" } else { "  FALHOU  ${texto}: $tem (esperado $esperado)"; $script:falhas++ }
}
function Alcanca($ip) { [bool](Test-Connection -ComputerName $ip -Count 1 -Quiet -ErrorAction SilentlyContinue) }
function Suspenso($id) {
  $t = (Get-Process -Id $id -ErrorAction SilentlyContinue).Threads
  if (-not $t) { return 'sumiu' }
  [bool](-not ($t | Where-Object { $_.ThreadState -ne 'Wait' -or $_.WaitReason -ne 'Suspended' }))
}
function Perfis { (Get-NetFirewallProfile | Sort-Object Name | ForEach-Object { $_.Name + '=' + $_.Enabled }) -join ';' }
function Passo($t) { cmd /c "echo T^| $t > COM1" }

$T = 'C:\lab-contencao'
New-Item -ItemType Directory -Force $T | Out-Null
"== preparo"
# senha curta de proposito: acima de 14 caracteres o net user para e faz uma pergunta
net user suporte 'Lab-Conter-1!' /add | Out-Null
Confere 'conta suporte criada' ([bool](Get-LocalUser suporte -ErrorAction SilentlyContinue)) True
Passo 'preparo feito'
Set-NetFirewallProfile -Name Private -Enabled False
$perfisAntes = Perfis
$alvo = Start-Process ping.exe -ArgumentList '-n', '1200', '127.0.0.1' -WindowStyle Hidden -PassThru
& $Pf coletar -perfil volateis -caso LAB-CONTENCAO -responsavel Laboratorio -saida $T -analisar=false -silencioso
$pacote = (Get-ChildItem $T -Filter *.zip | Select-Object -First 1).FullName
Confere 'pacote selado' ([bool]$pacote) True
Passo "coleta feita: $pacote"

# O que responde nesta rede antes de qualquer medida (na maquina do laboratorio, pode nao ser nada)
$equipe = '10.0.2.2'; $outro = '10.0.2.3'
$antesEquipe = Alcanca $equipe; $antesOutro = Alcanca $outro
"  rede antes: $equipe responde=$antesEquipe, $outro responde=$antesOutro, perfis $perfisAntes"

"== conter"
& $Pf conter -pacote $pacote -isolar -manter $equipe -bloquear-conta suporte -suspender $alvo.Id -operador Laboratorio -sim
Confere 'saida do conter' $LASTEXITCODE 0
Passo "conter: saida $LASTEXITCODE"
$regras = @(Get-NetFirewallRule -Group 'Pentefino contencao' -ErrorAction SilentlyContinue)
Confere 'regras de bloqueio criadas' $regras.Count 2
Confere 'regras ligadas e de bloqueio' (@($regras | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Block' }).Count) 2
$faixas = ($regras | Select-Object -First 1 | Get-NetFirewallAddressFilter).RemoteAddress -join ','
"  faixas bloqueadas: $faixas"
Confere 'faixas deixam a equipe de fora' ($faixas -match '0\.0\.0\.0-10\.0\.2\.1' -and $faixas -match '10\.0\.2\.3-255\.255\.255\.255') True
Confere 'perfis todos ligados' (Perfis) 'Domain=True;Private=True;Public=True'
if ($antesEquipe) { Confere 'equipe continua respondendo' (Alcanca $equipe) True } else { '  (sem resposta da equipe antes: nao da para medir)' }
if ($antesOutro) { Confere 'outro endereco deixou de responder' (Alcanca $outro) False } else { '  (sem resposta do outro endereco antes: nao da para medir)' }
Confere 'conta suporte desativada' (Get-LocalUser suporte).Enabled False
Confere 'processo suspenso' (Suspenso $alvo.Id) True
& $Pf conter -pacote $pacote -isolar -manter $equipe -sim 2>&1 | Out-Null
Confere 'isolar de novo e recusado' ($LASTEXITCODE -ne 0) True
& $Pf conter -pacote $pacote -bloquear-conta $env:USERNAME -sim 2>&1 | Out-Null
Confere 'bloquear a propria conta e recusado' ($LASTEXITCODE -ne 0) True
& $Pf conter -pacote $pacote -suspender $PID -sim 2>&1 | Out-Null
Confere 'suspender a propria sessao e recusado' ($LASTEXITCODE -ne 0) True
& $Pf conter -pacote $pacote -estado

"== desfazer"
& $Pf conter -pacote $pacote -desfazer -sim
Confere 'saida do desfazer' $LASTEXITCODE 0
Passo "desfazer: saida $LASTEXITCODE"
Confere 'regras removidas' (@(Get-NetFirewallRule -Group 'Pentefino contencao' -ErrorAction SilentlyContinue).Count) 0
Confere 'perfis como antes' (Perfis) $perfisAntes
if ($antesEquipe) { Confere 'equipe responde' (Alcanca $equipe) True }
if ($antesOutro) { Confere 'outro endereco voltou a responder' (Alcanca $outro) True }
Confere 'conta suporte ativa de novo' (Get-LocalUser suporte).Enabled True
Confere 'processo de volta' (Suspenso $alvo.Id) False
& $Pf conter -pacote $pacote -estado
& $Pf verificar $pacote | Out-Null
Confere 'pacote continua integro' $LASTEXITCODE 0
Stop-Process -Id $alvo.Id -Force -ErrorAction SilentlyContinue
Copy-Item (Join-Path $T '*_contencao.jsonl') $S -ErrorAction SilentlyContinue
if ($script:falhas -eq 0) { 'APROVADO' } else { "REPROVADO: $($script:falhas) falha(s)" }
