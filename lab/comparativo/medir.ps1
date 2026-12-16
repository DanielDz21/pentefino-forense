# Mede um comando dentro da máquina do comparativo: tempo de relógio, tempo de
# CPU e pico de memória do processo principal (os processos filhos não entram
# no pico nem na CPU; o tempo de relógio cobre tudo).
#   medir.ps1 <etapa> <volume de saída> <executável> [argumentos...]
$etapa, $saida, $exe = $args[0], $args[1], $args[2]
$resto = @($args | Select-Object -Skip 3)
$relogio = [Diagnostics.Stopwatch]::StartNew()
$p = Start-Process -FilePath $exe -ArgumentList $resto -PassThru -NoNewWindow `
    -RedirectStandardOutput "$saida\saida-$etapa.txt" -RedirectStandardError "$saida\erro-$etapa.txt"
$null = $p.Handle
# o pico de memória some quando o processo termina: é lido enquanto ele roda
$pico = 0
while (-not $p.WaitForExit(250)) {
    try { $p.Refresh(); if ($p.PeakWorkingSet64 -gt $pico) { $pico = $p.PeakWorkingSet64 } } catch {}
}
$relogio.Stop()
$c = [Globalization.CultureInfo]::InvariantCulture
@("segundos=" + $relogio.Elapsed.TotalSeconds.ToString('0.00', $c),
  "cpu_usuario=" + $p.UserProcessorTime.TotalSeconds.ToString('0.00', $c),
  "cpu_sistema=" + $p.PrivilegedProcessorTime.TotalSeconds.ToString('0.00', $c),
  "memoria_kb=" + [int]($pico / 1kb),
  "saida=" + $p.ExitCode) | Set-Content -Encoding ASCII "$saida\medida-$etapa.txt"
