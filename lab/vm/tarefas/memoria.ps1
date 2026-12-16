# Cenários de memória do Windows, para o leitor de memória
# (internal/artefatos/memoria). Roda dentro da máquina de laboratório, chamado
# pelo memoria.cmd; manda pela serial a referência (o que o próprio Windows
# informa: processos, módulos do processo de teste e módulos do kernel) e
# avisa quando a memória pode ser copiada (MEMORIA=1 no lab/vm/rodar.sh).
$ErrorActionPreference = 'Continue'
# numa máquina instalada com o roteiro do logon (preparar.ps1), ele segura a serial
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -like '*preparar.ps1*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
# e os processos de teste que ele criou saem, para ficarem só os desta tarefa
Get-Process PING -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 2
$serial = New-Object System.IO.Ports.SerialPort 'COM1', 115200
$serial.Encoding = [System.Text.Encoding]::UTF8
$serial.Open()
function Dizer($t) { $serial.Write($t + "`n") }
Dizer "TAREFA-INICIO|$PSCommandPath"
try {
    Add-Type -Namespace Lab -Name Mem -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint acesso, bool herda, int pid);
[DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr VirtualAllocEx(IntPtr proc, IntPtr end, IntPtr tam, uint tipo, uint protecao);
[DllImport("kernel32.dll", SetLastError=true)] public static extern bool WriteProcessMemory(IntPtr proc, IntPtr end, byte[] dados, IntPtr tam, out IntPtr escritos);
[DllImport("ntdll.dll")] public static extern int NtQuerySystemInformation(int classe, IntPtr dados, int tam, out int preciso);
'@
    # Cenário 1: processo comum (sem .NET) que recebe, de outro processo, uma
    # região privada com leitura, escrita e execução, com conteúdo conhecido.
    $alvo = Start-Process -FilePath "$env:SystemRoot\System32\ping.exe" -ArgumentList '-n 100000 127.0.0.1' -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 2
    $h = [Lab.Mem]::OpenProcess(0x1F0FFF, $false, $alvo.Id)
    $end = [Lab.Mem]::VirtualAllocEx($h, [IntPtr]::Zero, [IntPtr]8192, 0x3000, 0x40)
    $dados = New-Object byte[] 8192
    for ($i = 0; $i -lt 64; $i++) { $dados[$i] = 0x90 }
    $marca = [System.Text.Encoding]::ASCII.GetBytes('PENTEFINO-LAB-MEMORIA-INJETADA')
    [Array]::Copy($marca, 0, $dados, 64, $marca.Length)
    [Array]::Copy($marca, 0, $dados, 4096 + 64, $marca.Length)
    $n = [IntPtr]::Zero
    $ok = [Lab.Mem]::WriteProcessMemory($h, $end, $dados, [IntPtr]8192, [ref]$n)
    # Cenário 2: processo comum sem nada de errado, para comparar.
    $limpo = Start-Process -FilePath "$env:SystemRoot\System32\ping.exe" -ArgumentList '-n 100001 127.0.0.1' -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 45   # deixa o sistema assentar

    $so = Get-CimInstance Win32_OperatingSystem
    Dizer ('SO|{0}|{1}|{2}' -f $so.Caption, $so.Version, (Get-Item "$env:SystemRoot\System32\ntoskrnl.exe").VersionInfo.ProductVersion)
    Dizer ('RWX|{0}|{1:x}|{2}|{3}' -f $alvo.Id, $end.ToInt64(), $ok, $n.ToInt64())
    Dizer ('LIMPO|{0}' -f $limpo.Id)
    foreach ($m in (Get-Process -Id $alvo.Id).Modules) { Dizer ('MODULO|{0}|{1:x}|{2}' -f $alvo.Id, $m.BaseAddress.ToInt64(), $m.FileName) }
    foreach ($p in Get-CimInstance Win32_Process) {
        Dizer ('PROC|{0}|{1}|{2}|{3}|{4}' -f $p.ProcessId, $p.ParentProcessId, $p.Name, $p.ExecutablePath, $p.CommandLine)
    }
    # Módulos do kernel, como o Windows informa (SystemModuleInformation): cada
    # registro tem 296 bytes, com a base em 16, o tamanho em 24 e o caminho em 40.
    $tam = 0
    [void][Lab.Mem]::NtQuerySystemInformation(11, [IntPtr]::Zero, 0, [ref]$tam)
    $tam += 65536
    $buf = [Runtime.InteropServices.Marshal]::AllocHGlobal($tam)
    $r = [Lab.Mem]::NtQuerySystemInformation(11, $buf, $tam, [ref]$tam)
    if ($r -ne 0) { Dizer ('ERRO|NtQuerySystemInformation {0:x}' -f $r) }
    else {
        $qtd = [Runtime.InteropServices.Marshal]::ReadInt32($buf)
        for ($i = 0; $i -lt $qtd; $i++) {
            $e = [IntPtr]::Add($buf, 8 + 296 * $i)
            $base = [Runtime.InteropServices.Marshal]::ReadInt64($e, 16)
            $bytes = [Runtime.InteropServices.Marshal]::ReadInt32($e, 24)
            $caminho = [Runtime.InteropServices.Marshal]::PtrToStringAnsi([IntPtr]::Add($e, 40))
            Dizer ('DRIVER|{0:x}|{1:x}|{2}' -f $base, $bytes, $caminho)
        }
    }
} catch { Dizer ('ERRO|' + $_) }
Dizer 'MEMORIA-PRONTA'
Start-Sleep -Seconds 86400
