package collector

import (
	"encoding/base64"
	"strings"
	"time"
	"unicode/utf16"
)

// ps monta uma chamada ao Windows PowerShell 5.1 (presente em todo Windows suportado),
// sem perfil do usuário e com saída em UTF-8. O script vai em -EncodedCommand
// (UTF-16LE em Base64) para evitar problemas de escape de aspas na linha de comando.
func ps(script string) []string {
	full := "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; " + script
	return []string{"powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodePS(full)}
}

func encodePS(s string) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// describeCmd devolve a linha de comando legível para o manifesto,
// decodificando o script PowerShell quando houver.
func describeCmd(cmd []string) string {
	for i, a := range cmd {
		if a == "-EncodedCommand" && i+1 < len(cmd) {
			if raw, err := base64.StdEncoding.DecodeString(cmd[i+1]); err == nil && len(raw)%2 == 0 {
				u := make([]uint16, len(raw)/2)
				for j := range u {
					u[j] = uint16(raw[2*j]) | uint16(raw[2*j+1])<<8
				}
				return strings.Join(cmd[:i], " ") + " -Command " + string(utf16.Decode(u))
			}
		}
	}
	return strings.Join(cmd, " ")
}

// csvOut envolve o script num bloco para que comandos como foreach possam ser
// encadeados no pipeline, e converte o resultado em CSV.
func csvOut(s string) string { return "& {\n" + s + "\n} | ConvertTo-Csv -NoTypeInformation" }

// evtx gera um artefato de exportação de log de eventos via wevtutil.
func evtx(channel string, p Profile) Artifact {
	file := strings.NewReplacer("/", "_", " ", "_").Replace(channel)
	return Artifact{
		ID: "logs.evtx." + strings.ToLower(file), Description: "Log de eventos " + channel, Category: "logs",
		Order: OrdemLogs, Profile: p, NeedsAdmin: true,
		Export: []string{"wevtutil", "epl", channel, "{OUT}"}, Output: "logs/evtx/" + file + ".evtx",
		Timeout: 10 * time.Minute,
	}
}

// hive gera um artefato de exportação de hive do registro via reg save.
func hive(name string) Artifact {
	return Artifact{
		ID: "registro." + strings.ToLower(name), Description: "Hive HKLM\\" + name, Category: "registro",
		Order: OrdemArquivos, Profile: Completo, NeedsAdmin: true,
		Export: []string{"reg", "save", `HKLM\` + name, "{OUT}", "/y"}, Output: "registro/" + name,
	}
}

const runKeysPS = `$keys = @(
 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
 'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run',
 'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon',
 'HKLM:\System\CurrentControlSet\Control\Session Manager')
Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | ForEach-Object {
 $keys += "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\Run"
 $keys += "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\RunOnce" }
foreach ($k in $keys) { $i = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
 if ($i) { $i.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
  [pscustomobject]@{Chave=$k; Valor=$_.Name; Dados=[string]$_.Value} } } }`

const processesPS = `$h=@{}; Get-CimInstance Win32_Process | ForEach-Object { $p=$_.ExecutablePath; $s=''
 if ($p) { if (-not $h.ContainsKey($p)) { $h[$p]=(Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash }; $s=$h[$p] }
 [pscustomobject]@{PID=$_.ProcessId; PPID=$_.ParentProcessId; Nome=$_.Name; Inicio=$(if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString('o') }); Caminho=$p; SHA256=$s; LinhaDeComando=$_.CommandLine} }`

// tasksPS lista tarefas agendadas com nomes de coluna fixos (o CSV do schtasks
// muda de cabeçalho conforme o idioma do Windows).
const tasksPS = `Get-ScheduledTask | ForEach-Object { $t=$_; $i=$t | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
 [pscustomobject]@{Caminho=$t.TaskPath; Nome=$t.TaskName; Estado=[string]$t.State; Autor=$t.Author; UsuarioExecucao=$t.Principal.UserId
  Acoes=(($t.Actions | ForEach-Object { ($_.Execute + ' ' + $_.Arguments).Trim() }) -join ' || ')
  Criada=$t.Date; UltimaExecucao=$(if ($i.LastRunTime) { $i.LastRunTime.ToUniversalTime().ToString('o') }); Descricao=$t.Description } }`

// keyEventsPS extrai, dos últimos 30 dias, os eventos mais úteis para a triagem,
// em CSV com horário UTC. Complementa os .evtx completos.
const keyEventsPS = `$ini=(Get-Date).AddDays(-30)
$filtros=@(
 @{LogName='Security'; Id=1102,4624,4625,4648,4672,4688,4697,4698,4702,4720,4722,4724,4728,4732,4738,4740,4756; StartTime=$ini},
 @{LogName='System'; Id=104,7036,7040,7045; StartTime=$ini},
 @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4103,4104; StartTime=$ini},
 @{LogName='Microsoft-Windows-TaskScheduler/Operational'; Id=106,140,141,200; StartTime=$ini},
 @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1006,1007,1116,1117,5001,5007; StartTime=$ini},
 @{LogName='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id=21,22,24,25; StartTime=$ini})
foreach ($f in $filtros) { Get-WinEvent -FilterHashtable $f -MaxEvents 20000 -ErrorAction SilentlyContinue | ForEach-Object {
 $m = $_.Message; if (-not $m) { $m = ($_.Properties | ForEach-Object { [string]$_.Value }) -join ' | ' }
 [pscustomobject]@{HorarioUTC=$_.TimeCreated.ToUniversalTime().ToString('o'); Log=$_.LogName; Id=$_.Id; Nivel=$_.LevelDisplayName
  Provedor=$_.ProviderName; Dados=(($_.Properties | ForEach-Object { [string]$_.Value }) -join ' | ')
  Mensagem=($m -replace '\s+',' ').Substring(0, [Math]::Min(1500, ($m -replace '\s+',' ').Length)) } } }`

const servicesPS = `Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,StartName,ProcessId,PathName`

const programsPS = `Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
 Where-Object DisplayName | Select-Object DisplayName,DisplayVersion,Publisher,InstallDate,InstallLocation`

const wmiPS = `foreach ($c in '__EventFilter','__EventConsumer','__FilterToConsumerBinding') {
 "===== $c ====="; Get-CimInstance -Namespace root\subscription -ClassName $c -ErrorAction SilentlyContinue | Format-List * | Out-String -Width 4096 }`

const defenderPS = `"===== Status ====="; Get-MpComputerStatus | Format-List * | Out-String -Width 4096
"===== Exclusoes e preferencias ====="; Get-MpPreference | Select-Object Exclusion*,Disable* | Format-List | Out-String -Width 4096
"===== Deteccoes ====="; Get-MpThreatDetection | Format-List * | Out-String -Width 4096`

func windowsArtifacts() []Artifact {
	return []Artifact{
		// ---- 1. Memória e processos ----
		{ID: "sistema.host", Description: "Identificação do host, relógio e interfaces", Category: "sistema",
			Order: OrdemMemoria, Func: hostInfo, Output: "sistema/host.json"},
		{ID: "processos.cim", Description: "Processos com linha de comando, pai e hash do executável", Category: "processos",
			Order: OrdemMemoria, Cmd: ps(csvOut(processesPS)), Output: "processos/processos.csv", Timeout: 5 * time.Minute},
		{ID: "processos.tasklist", Description: "Processos com usuário e janela (tasklist /v)", Category: "processos",
			Order: OrdemMemoria, Cmd: []string{"tasklist", "/v", "/fo", "csv"}, Output: "processos/tasklist_v.csv"},
		{ID: "processos.servicos", Description: "Serviços hospedados por processo (tasklist /svc)", Category: "processos",
			Order: OrdemMemoria, Cmd: []string{"tasklist", "/svc", "/fo", "csv"}, Output: "processos/tasklist_svc.csv"},
		{ID: "rede.conexoes", Description: "Conexões de rede com PID", Category: "rede",
			Order: OrdemMemoria, Cmd: []string{"netstat", "-ano"}, Output: "rede/netstat_ano.txt"},
		{ID: "rede.conexoes_binario", Description: "Conexões de rede com executável (netstat -b)", Category: "rede",
			Order: OrdemMemoria, NeedsAdmin: true, Cmd: []string{"netstat", "-anob"}, Output: "rede/netstat_anob.txt", Timeout: 5 * time.Minute},
		{ID: "sessoes.usuarios", Description: "Sessões de usuário (query user)", Category: "sessoes",
			Order: OrdemMemoria, Cmd: []string{"quser"}, Output: "sessoes/quser.txt"},
		{ID: "sessoes.smb_entrada", Description: "Sessões SMB de entrada", Category: "sessoes",
			Order: OrdemMemoria, NeedsAdmin: true, Cmd: []string{"net", "session"}, Output: "sessoes/net_session.txt"},

		// ---- 2. Rede ----
		{ID: "rede.dns_cache", Description: "Cache de DNS", Category: "rede",
			Order: OrdemRede, Cmd: []string{"ipconfig", "/displaydns"}, Output: "rede/dns_cache.txt"},
		{ID: "rede.arp", Description: "Tabela ARP", Category: "rede",
			Order: OrdemRede, Cmd: []string{"arp", "-a"}, Output: "rede/arp.txt"},
		{ID: "rede.rotas", Description: "Tabela de rotas", Category: "rede",
			Order: OrdemRede, Cmd: []string{"route", "print"}, Output: "rede/route.txt"},
		{ID: "rede.interfaces", Description: "Configuração IP", Category: "rede",
			Order: OrdemRede, Cmd: []string{"ipconfig", "/all"}, Output: "rede/ipconfig_all.txt"},
		{ID: "rede.unidades_mapeadas", Description: "Unidades de rede mapeadas", Category: "rede",
			Order: OrdemRede, Cmd: []string{"net", "use"}, Output: "rede/net_use.txt"},
		{ID: "rede.compartilhamentos", Description: "Compartilhamentos locais", Category: "rede",
			Order: OrdemRede, Cmd: []string{"net", "share"}, Output: "rede/net_share.txt"},
		{ID: "rede.firewall", Description: "Estado do firewall", Category: "rede",
			Order: OrdemRede, Cmd: []string{"netsh", "advfirewall", "show", "allprofiles"}, Output: "rede/firewall_perfis.txt"},
		{ID: "rede.firewall_regras", Description: "Regras do firewall", Category: "rede",
			Order: OrdemRede, Profile: Completo, Cmd: []string{"netsh", "advfirewall", "firewall", "show", "rule", "name=all", "verbose"}, Output: "rede/firewall_regras.txt"},
		{ID: "rede.hosts", Description: "Arquivo hosts", Category: "rede",
			Order: OrdemRede, Paths: []string{`%SystemRoot%\System32\drivers\etc\hosts`}},

		// ---- 3. Estado do sistema ----
		{ID: "sistema.systeminfo", Description: "Informações do sistema e hotfixes", Category: "sistema",
			Order: OrdemSistema, Cmd: []string{"systeminfo", "/fo", "list"}, Output: "sistema/systeminfo.txt"},
		{ID: "contas.usuarios_locais", Description: "Contas locais", Category: "contas",
			Order: OrdemSistema, Cmd: ps(csvOut("Get-LocalUser | Select-Object Name,Enabled,LastLogon,PasswordLastSet,PasswordRequired,SID,Description")), Output: "contas/usuarios_locais.csv"},
		{ID: "contas.administradores", Description: "Membros do grupo Administradores", Category: "contas",
			Order: OrdemSistema, Cmd: ps(csvOut("Get-LocalGroupMember -SID S-1-5-32-544 | Select-Object Name,ObjectClass,PrincipalSource,SID")), Output: "contas/administradores.csv"},
		{ID: "contas.whoami", Description: "Contexto de execução da coleta", Category: "contas",
			Order: OrdemSistema, Cmd: []string{"whoami", "/all"}, Output: "contas/whoami.txt"},
		{ID: "sistema.programas", Description: "Programas instalados", Category: "sistema",
			Order: OrdemSistema, Cmd: ps(csvOut(programsPS)), Output: "sistema/programas.csv"},
		{ID: "sistema.defender", Description: "Status, exclusões e detecções do Microsoft Defender", Category: "sistema",
			Order: OrdemSistema, Cmd: ps(defenderPS), Output: "sistema/defender.txt"},

		// ---- 4. Persistência ----
		{ID: "persistencia.tarefas", Description: "Tarefas agendadas", Category: "persistencia",
			Order: OrdemPersistencia, Cmd: []string{"schtasks", "/query", "/fo", "csv", "/v"}, Output: "persistencia/tarefas.csv"},
		{ID: "persistencia.tarefas_detalhe", Description: "Tarefas agendadas com ações e última execução", Category: "persistencia",
			Order: OrdemPersistencia, Cmd: ps(csvOut(tasksPS)), Output: "persistencia/tarefas_detalhe.csv", Timeout: 5 * time.Minute},
		{ID: "persistencia.servicos", Description: "Serviços e binários", Category: "persistencia",
			Order: OrdemPersistencia, Cmd: ps(csvOut(servicesPS)), Output: "persistencia/servicos.csv"},
		{ID: "persistencia.run_keys", Description: "Chaves Run/RunOnce, Winlogon e Session Manager", Category: "persistencia",
			Order: OrdemPersistencia, Cmd: ps(csvOut(runKeysPS)), Output: "persistencia/run_keys.csv"},
		{ID: "persistencia.wmi", Description: "Assinaturas de eventos WMI", Category: "persistencia",
			Order: OrdemPersistencia, NeedsAdmin: true, Cmd: ps(wmiPS), Output: "persistencia/wmi_subscriptions.txt"},
		{ID: "persistencia.inicializar", Description: "Pastas Inicializar (Startup)", Category: "persistencia",
			Order: OrdemPersistencia, Paths: []string{`%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp\*`,
				`%SystemDrive%\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\*`}},

		// ---- 5. Logs e históricos ----
		{ID: "logs.eventos_chave", Description: "Eventos-chave dos últimos 30 dias (logon, contas, serviços, PowerShell, Defender) em CSV", Category: "logs",
			Order: OrdemLogs, NeedsAdmin: true, Cmd: ps(csvOut(keyEventsPS)), Output: "logs/eventos_chave.csv", Timeout: 10 * time.Minute},
		evtx("Security", Rapido),
		evtx("System", Rapido),
		evtx("Microsoft-Windows-PowerShell/Operational", Rapido),
		evtx("Microsoft-Windows-Sysmon/Operational", Rapido),
		evtx("Microsoft-Windows-Windows Defender/Operational", Rapido),
		evtx("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", Rapido),
		evtx("Application", Completo),
		evtx("Windows PowerShell", Completo),
		evtx("Microsoft-Windows-TaskScheduler/Operational", Completo),
		evtx("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", Completo),
		evtx("Microsoft-Windows-WMI-Activity/Operational", Completo),
		{ID: "logs.historico_powershell", Description: "Histórico PSReadLine dos usuários", Category: "logs",
			Order: OrdemLogs, Paths: []string{`%SystemDrive%\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\*.txt`}},
		{ID: "execucao.prefetch", Description: "Arquivos Prefetch (evidência de execução)", Category: "execucao",
			Order: OrdemLogs, NeedsAdmin: true, Paths: []string{`%SystemRoot%\Prefetch\*.pf`}},

		// ---- 6. Registro e varreduras ----
		{ID: "ntfs.mft", Description: "$MFT do volume do sistema, lida do disco em modo bruto", Category: "ntfs",
			Order: OrdemArquivos, Profile: Completo, NeedsAdmin: true, Func: copiarMFT, Output: "ntfs/MFT", Timeout: 30 * time.Minute},
		{ID: "arquivos.bloqueados", Description: "Arquivos bloqueados (NTUSER.DAT, UsrClass.dat, Amcache, SRUM) via cópia de sombra temporária", Category: "registro",
			Order: OrdemArquivos, Profile: Completo, NeedsAdmin: true, Timeout: 20 * time.Minute, Shadow: []string{
				`Windows\AppCompat\Programs\Amcache.hve`, `Windows\AppCompat\Programs\Amcache.hve.LOG1`, `Windows\AppCompat\Programs\Amcache.hve.LOG2`,
				`Users\*\NTUSER.DAT`, `Users\*\ntuser.dat.LOG1`, `Users\*\ntuser.dat.LOG2`,
				`Users\*\AppData\Local\Microsoft\Windows\UsrClass.dat`, `Users\*\AppData\Local\Microsoft\Windows\UsrClass.dat.LOG1`, `Users\*\AppData\Local\Microsoft\Windows\UsrClass.dat.LOG2`,
				`Windows\System32\sru\SRUDB.dat`,
				`Windows\System32\config\SYSTEM.LOG1`, `Windows\System32\config\SYSTEM.LOG2`, `Windows\System32\config\SOFTWARE.LOG1`, `Windows\System32\config\SOFTWARE.LOG2`,
				`Users\*\AppData\Roaming\Microsoft\Windows\Recent\*.lnk`,
			}},
		hive("SYSTEM"),
		hive("SOFTWARE"),
		hive("SAM"),
		hive("SECURITY"),
		{ID: "arquivos.temporarios", Description: "Arquivos em pastas temporárias e públicas, com hash", Category: "arquivos",
			Order: OrdemArquivos, Func: scanDirs([]string{`%SystemRoot%\Temp`, `%SystemDrive%\Users\*\AppData\Local\Temp`,
				`%SystemDrive%\Users\Public`, `%SystemDrive%\PerfLogs`}, 3), Output: "arquivos/temporarios.csv", Timeout: 10 * time.Minute},
	}
}
