<#
.SYNOPSIS
  Desfaz o que simular.ps1 criou. Execute como administrador:
    powershell -ExecutionPolicy Bypass -File .\limpar.ps1
#>
$ErrorActionPreference = 'SilentlyContinue'
$estadoArq = "$env:ProgramData\bemtevi-lab-estado.json"
$estado = if (Test-Path $estadoArq) { Get-Content $estadoArq -Raw | ConvertFrom-Json } else { $null }

if ($estado.PidW7) { Stop-Process -Id $estado.PidW7 -Force }
Remove-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'BemteviLab'
Unregister-ScheduledTask -TaskName 'BemteviLab' -Confirm:$false
& sc.exe delete BemteviLab | Out-Null
Remove-MpPreference -ExclusionPath 'C:\BemteviLab'

$ns = 'root\subscription'
Get-WmiObject -Namespace $ns -Class __FilterToConsumerBinding | Where-Object { $_.Filter -like '*BemteviLab*' } | Remove-WmiObject
Get-WmiObject -Namespace $ns -Class __EventFilter -Filter "Name='BemteviLab'" | Remove-WmiObject
Get-WmiObject -Namespace $ns -Class CommandLineEventConsumer -Filter "Name='BemteviLab'" | Remove-WmiObject

Remove-LocalUser -Name 'labbemtevi'
Remove-Item -Recurse -Force "$env:PUBLIC\bemtevi-lab"
Remove-Item -Force "$env:APPDATA\Microsoft\Windows\Recent\BEMTEVI-LAB documento-lab.lnk"
Remove-Item -Recurse -Force "$env:SystemDrive\Users\bemtevi-lab-perfil"
Remove-Item -Force "$env:SystemDrive\inetpub\wwwroot\bemtevi-lab.aspx"
if (Test-Path "$env:SystemDrive\inetpub\wwwroot\.bemtevi-lab-criada") {
    Remove-Item -Force "$env:SystemDrive\inetpub\wwwroot\.bemtevi-lab-criada"
    if (-not (Get-ChildItem "$env:SystemDrive\inetpub\wwwroot" -Force)) { Remove-Item -Force "$env:SystemDrive\inetpub\wwwroot" }
    if ((Test-Path "$env:SystemDrive\inetpub") -and -not (Get-ChildItem "$env:SystemDrive\inetpub" -Force)) { Remove-Item -Force "$env:SystemDrive\inetpub" }
}

if ($estado -and -not $estado.ScriptBlockLoggingExistia) {
    Remove-Item -Path 'HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Recurse -Force
}
if ($estado -and $estado.AuditoriaLogonAntes -and $estado.AuditoriaLogonAntes -notmatch 'Failure|Falha') {
    & auditpol /set /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}' /failure:disable | Out-Null
}
Clear-DnsClientCache
Remove-Item $estadoArq -Force
Write-Host 'Limpeza concluída. Os eventos já gravados nos logs (W4, W5, W11) e no diário USN (W12) permanecem, como é esperado.'
