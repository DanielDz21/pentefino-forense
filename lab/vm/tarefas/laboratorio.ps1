# Tarefa do roteiro do laboratório (lab/ROTEIRO.md) dentro da máquina virtual:
# coleta de linha de base, simulação dos cenários e coleta depois dela. Os
# pacotes vão para o volume SAIDA; a análise é feita fora, na máquina de
# desenvolvimento. Rode com DESCARTAR=1 para a máquina voltar a ficar limpa.
$ErrorActionPreference = 'Continue'
$cd = Split-Path $PSCommandPath
$saida = (Get-Volume -FileSystemLabel SAIDA).DriveLetter + ':'
$pf = "$cd\pentefino.exe"
"sistema: $((Get-CimInstance Win32_OperatingSystem).Caption) $((Get-CimInstance Win32_OperatingSystem).Version)"
& $pf versao
$t = Get-Date
& $pf coletar -caso LAB-BASE -responsavel Laboratorio -perfil completo -saida "$saida\base" -analisar=false -silencioso
"coleta de base: saída $LASTEXITCODE, $([int]((Get-Date) - $t).TotalSeconds) s"
powershell -NoProfile -ExecutionPolicy Bypass -File "$cd\lab\windows\simular.ps1" -EstouNoLaboratorio *> "$saida\simular.txt"
"simulação: saída $LASTEXITCODE"
Start-Sleep -Seconds 20
$t = Get-Date
& $pf coletar -caso LAB-RAPIDO -responsavel Laboratorio -saida "$saida\rapido" -analisar=false -silencioso
"coleta rápida: saída $LASTEXITCODE, $([int]((Get-Date) - $t).TotalSeconds) s"
$t = Get-Date
& $pf coletar -caso LAB-COMPLETO -responsavel Laboratorio -perfil completo -saida "$saida\completo" -analisar=false -silencioso
"coleta completa: saída $LASTEXITCODE, $([int]((Get-Date) - $t).TotalSeconds) s"
Get-ChildItem "$saida\base", "$saida\rapido", "$saida\completo" -Filter *.zip | ForEach-Object { "{0} {1:N0} bytes" -f $_.Name, $_.Length }
