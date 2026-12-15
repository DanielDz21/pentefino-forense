# Coleta a própria máquina e interpreta os mesmos arquivos com o pentefino e
# com as ferramentas de Eric Zimmerman. Chamado pelo conferencia.cmd; os passos
# são os do workflow conferencia.yml.
param([string]$Cd, [string]$Saida)
$ErrorActionPreference = 'Continue'
function aviso($m) { cmd /c "echo T^| $m > COM1" }
$pentefino = Join-Path $Cd 'pentefino.exe'
$t = 'C:\lab-ez'
New-Item -ItemType Directory $t, "$t\nosso", "$t\ezout", "$t\ez" -Force | Out-Null
Set-Location $t

Expand-Archive (Join-Path $Cd 'dotnet.zip') "$t\dotnet" -Force
$env:DOTNET_ROOT = "$t\dotnet"
$env:PATH = "$t\dotnet;$env:PATH"
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
foreach ($z in Get-ChildItem (Join-Path $Cd 'ez') -Filter *.zip) {
  Expand-Archive $z.FullName "$t\ez\$($z.BaseName)" -Force
}
function exe($n) { (Get-ChildItem "$t\ez\$n" -Recurse -Filter "$n.exe" | Select-Object -First 1).FullName }
aviso 'ferramentas extraidas'

# atividade, para haver Prefetch recente
foreach ($i in 1..3) {
  cmd.exe /c "whoami & hostname & ipconfig >nul"
  & "$env:windir\System32\where.exe" notepad.exe | Out-Null
  & "$env:windir\System32\tasklist.exe" | Out-Null
  Start-Sleep 2
}
Start-Sleep 20

& $pentefino coletar -caso EZ -responsavel Laboratorio -perfil completo -saida "$t\coleta" -analisar=false -silencioso
aviso "coleta: saida $LASTEXITCODE"
$d = (Get-ChildItem "$t\coleta" -Directory | Select-Object -First 1).FullName

$pf = Join-Path $d 'arquivos\C\Windows\Prefetch'
if (Test-Path $pf) {
  $arqs = Get-ChildItem $pf -Filter *.pf | ForEach-Object FullName
  if ($arqs) {
    & $pentefino interpretar -saida nosso\prefetch.jsonl @arqs
    & (exe PECmd) -d $pf --csv ezout\pecmd -q
  }
}
aviso 'prefetch'
$sys = Join-Path $d 'registro\SYSTEM'
& $pentefino interpretar -tipo shimcache -saida nosso\shimcache.jsonl $sys
& (exe AppCompatCacheParser) -f $sys --csv ezout\shimcache --nl
$am = Join-Path $d 'arquivos\C\Windows\AppCompat\Programs\Amcache.hve'
& $pentefino interpretar -tipo amcache -saida nosso\amcache.jsonl $am
& (exe AmcacheParser) -f $am --csv ezout\amcache -i
aviso 'registro'
foreach ($c in 'System', 'Security') {
  $ev = Join-Path $d "logs\evtx\$c.evtx"
  & $pentefino interpretar -saida "nosso\evtx_$c.jsonl" $ev
  & (exe EvtxECmd) -f $ev --csv ezout\evtx --csvf "$c.csv"
}
aviso 'evtx'
$j = Join-Path $d 'arquivos\C\$Extend\$UsnJrnl%3A$J'
if (Test-Path -LiteralPath $j) {
  New-Item -ItemType Directory usn | Out-Null
  Copy-Item -LiteralPath $j -Destination 'usn\$J'
  & $pentefino interpretar -tipo usn -saida nosso\usn.jsonl 'usn\$J'
  & (exe MFTECmd) -f 'usn\$J' --csv ezout\usn
}
aviso 'usn'
$mft = Join-Path $d 'ntfs\MFT'
if (Test-Path -LiteralPath $mft) {
  & $pentefino exportar -formato bodyfile -sem-sigma -saida nosso $d
  & $pentefino interpretar -tipo mft -saida nosso\mft.jsonl $mft
  & (exe MFTECmd) -f $mft --csv ezout\mft
  Copy-Item -LiteralPath $mft -Destination (Join-Path $Saida 'MFT')
}
aviso 'mft'
New-Item -ItemType Directory lnks | Out-Null
Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs" -Recurse -Filter *.lnk |
  Group-Object Name | ForEach-Object { Copy-Item -LiteralPath $_.Group[0].FullName -Destination lnks }
$lnks = @(Get-ChildItem lnks -Filter *.lnk | ForEach-Object FullName)
& $pentefino interpretar -tipo lnk -saida nosso\lnk.jsonl @lnks
& (exe LECmd) -d lnks --csv ezout\lnk -q
$jl = Get-ChildItem (Join-Path $d 'arquivos\C\Users') -Recurse -Filter *.automaticDestinations-ms -ErrorAction SilentlyContinue
if ($jl) {
  New-Item -ItemType Directory jls | Out-Null
  $jl | Group-Object Name | ForEach-Object { Copy-Item -LiteralPath $_.Group[0].FullName -Destination jls }
  $arqs = @(Get-ChildItem jls | ForEach-Object FullName)
  & $pentefino interpretar -tipo jumplist -saida nosso\jumplist.jsonl @arqs
  & (exe JLECmd) -d jls --csv ezout\jumplist -q
}
aviso 'atalhos'
$sru = Join-Path $d 'arquivos\C\Windows\System32\sru\SRUDB.dat'
if (Test-Path -LiteralPath $sru) {
  & $pentefino interpretar -tipo srum -saida nosso\srum.jsonl $sru
  & (exe SrumECmd) -f $sru -r (Join-Path $d 'registro\SOFTWARE') --csv ezout\srum
  Copy-Item -LiteralPath $sru -Destination (Join-Path $Saida 'SRUDB.dat')
}
aviso 'srum'
Get-ChildItem ezout, nosso -Recurse -File | ForEach-Object { "$($_.Length)`t$($_.FullName)" }
Copy-Item nosso, ezout -Destination $Saida -Recurse -Force
exit 0
