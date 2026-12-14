# Põe o roteiro novo do logon (o que sabe rodar tarefa.ps1 do CD) numa máquina
# instalada antes de ele existir. É chamado uma vez, digitado pelo vm.py
# (TECLAS=1), e fica no disco.
$ErrorActionPreference = 'Continue'
Get-Process powershell -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $PID } | Stop-Process -Force
Start-Sleep -Seconds 2
$serial = New-Object System.IO.Ports.SerialPort 'COM1', 115200
$serial.Open()
try {
    Copy-Item (Join-Path (Split-Path $PSCommandPath) 'preparar.ps1') C:\lab\preparar.ps1 -Force
    $serial.Write("GANCHO|instalado`n")
} catch { $serial.Write("ERRO|$_`n") }
$serial.Write("TAREFA-CONCLUIDA`n")
