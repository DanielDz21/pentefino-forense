# Roda dentro da máquina de laboratório, no logon. Sem tarefa no CD, cria os
# cenários de memória, manda pela serial a referência (processos vistos pelo
# próprio Windows) e avisa que a memória pode ser copiada. Com um tarefa.ps1
# no CD (lab/vm/rodar.sh), roda a tarefa e avisa quando ela termina.
$ErrorActionPreference = 'Continue'
$serial = New-Object System.IO.Ports.SerialPort 'COM1', 115200
$serial.Encoding = [System.Text.Encoding]::UTF8
$serial.Open()
function Dizer($t) { $serial.Write($t + "`n") }
Dizer 'LAB-INICIO'
try {
    New-Item -ItemType Directory -Force C:\lab | Out-Null
    if ($PSCommandPath -notlike 'C:\lab\*') {
        # nas próximas inicializações o roteiro roda de novo, do disco
        Copy-Item $PSCommandPath C:\lab\preparar.ps1 -Force
        New-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name PentefinoLab -Force `
            -Value 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\lab\preparar.ps1' | Out-Null
    }
    # Se o CD da vez traz um tarefa.ps1 (lab/vm/rodar.sh), a máquina roda a
    # tarefa no lugar dos cenários de memória e avisa quando ela termina.
    $tarefa = 'D', 'E', 'F', 'G' | ForEach-Object { "${_}:\tarefa.ps1" } | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($tarefa) {
        Dizer "TAREFA-INICIO|$tarefa"
        try {
            [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
            & powershell -NoProfile -ExecutionPolicy Bypass -File $tarefa 2>&1 | ForEach-Object { Dizer ('T| ' + $_) }
            Dizer ('TAREFA-SAIDA|' + $LASTEXITCODE)
        } catch { Dizer ('ERRO|' + $_) }
        Dizer 'TAREFA-CONCLUIDA'
        Start-Sleep -Seconds 86400
    }
    Add-Type -Namespace Lab -Name Mem -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint acesso, bool herda, int pid);
[DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr VirtualAllocEx(IntPtr proc, IntPtr end, IntPtr tam, uint tipo, uint protecao);
'@
    # Cenário 1: processo comum (sem .NET) que recebe, de outro processo, uma
    # região privada com leitura, escrita e execução. É o desenho de injeção.
    $alvo = Start-Process -FilePath "$env:SystemRoot\System32\ping.exe" -ArgumentList '-n 100000 127.0.0.1' -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 2
    $h = [Lab.Mem]::OpenProcess(0x1F0FFF, $false, $alvo.Id)
    $end = [Lab.Mem]::VirtualAllocEx($h, [IntPtr]::Zero, [IntPtr]8192, 0x3000, 0x40)
    # Cenário 2: processo comum sem nada de errado, para comparar.
    $limpo = Start-Process -FilePath "$env:SystemRoot\System32\ping.exe" -ArgumentList '-n 100001 127.0.0.1' -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 45   # deixa o sistema assentar depois do logon

    $so = Get-CimInstance Win32_OperatingSystem
    Dizer ('SO|{0}|{1}|{2}' -f $so.Caption, $so.Version, (Get-Item "$env:SystemRoot\System32\ntoskrnl.exe").VersionInfo.ProductVersion)
    Dizer ('RWX|{0}|{1:x}' -f $alvo.Id, $end.ToInt64())
    Dizer ('LIMPO|{0}' -f $limpo.Id)
    foreach ($m in (Get-Process -Id $alvo.Id).Modules) { Dizer ('MODULO|{0}|{1:x}|{2}' -f $alvo.Id, $m.BaseAddress.ToInt64(), $m.FileName) }
    foreach ($p in Get-CimInstance Win32_Process) {
        Dizer ('PROC|{0}|{1}|{2}|{3}|{4}' -f $p.ProcessId, $p.ParentProcessId, $p.Name, $p.ExecutablePath, $p.CommandLine)
    }
} catch { Dizer ('ERRO|' + $_) }
Dizer 'PRONTO-PARA-COPIAR-A-MEMORIA'
Start-Sleep -Seconds 86400
