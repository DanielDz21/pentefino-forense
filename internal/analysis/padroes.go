package analysis

import (
	"net"
	"regexp"
	"strings"
	"time"
)

// padrao associa uma expressão a um significado para o relatório.
type padrao struct {
	re        *regexp.Regexp
	sev       Severidade
	tecnica   string
	categoria string
	motivo    string
}

func p(expr string, sev Severidade, tecnica, cat, motivo string) padrao {
	return padrao{regexp.MustCompile(`(?i)` + expr), sev, tecnica, cat, motivo}
}

// Comandos suspeitos no Windows (linha de comando de processos, tarefas, serviços, Run keys, PowerShell).
var padroesCmdWindows = []padrao{
	p(`mimikatz|sekurlsa|lsadump::|invoke-mimikatz`, Critica, "T1003", "credenciais", "ferramenta de roubo de credenciais (Mimikatz)"),
	p(`procdump.{0,40}lsass|comsvcs(\.dll)?.{0,20}minidump|rundll32.{0,60}minidump`, Critica, "T1003.001", "credenciais", "cópia da memória do LSASS, onde ficam credenciais"),
	p(`reg(\.exe)?\s+save\s+hklm\\(sam|security)`, Critica, "T1003", "credenciais", "cópia das bases de senhas do registro (SAM/SECURITY)"),
	p(`vssadmin.{0,20}delete\s+shadows|wmic.{0,20}shadowcopy\s+delete|wbadmin.{0,20}delete|bcdedit.{0,40}recoveryenabled\s+no`, Critica, "T1490", "impacto", "apagamento de cópias de sombra ou backups, típico de ransomware"),
	p(`wevtutil(\.exe)?\s+(cl|clear-log)\b|clear-eventlog`, Alta, "T1070.001", "evasao", "limpeza de logs de eventos"),
	p(`set-mppreference.{0,80}(disable|exclusion)|add-mppreference.{0,40}exclusion`, Alta, "T1562.001", "evasao", "alteração das proteções do Microsoft Defender"),
	p(`-e(nc|ncodedcommand|ncoded)?\s+[a-z0-9+/=]{40,}`, Alta, "T1027", "execucao", "PowerShell com comando codificado em Base64"),
	p(`frombase64string`, Media, "T1027", "execucao", "decodificação de Base64 em script"),
	p(`downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|net\.webclient|start-bitstransfer|invoke-restmethod`, Alta, "T1105", "execucao", "download de conteúdo da internet por script"),
	p(`\biex\b|invoke-expression`, Media, "T1059.001", "execucao", "execução dinâmica de código no PowerShell (IEX)"),
	p(`-w(indowstyle)?\s+h(idden)?\b`, Media, "T1059.001", "execucao", "PowerShell com janela oculta"),
	p(`mshta(\.exe)?\s+["']?(https?|javascript|vbscript):`, Alta, "T1218", "execucao", "mshta executando conteúdo remoto ou script"),
	p(`regsvr32.{0,80}/i:\s*https?`, Alta, "T1218", "execucao", "regsvr32 carregando conteúdo remoto (Squiblydoo)"),
	p(`rundll32.{0,80}(javascript:|https?://)`, Alta, "T1218", "execucao", "rundll32 executando script ou conteúdo remoto"),
	p(`certutil.{0,40}(-urlcache|-decode|-split)`, Alta, "T1105", "execucao", "certutil usado para baixar ou decodificar arquivos"),
	p(`bitsadmin.{0,40}/transfer`, Media, "T1105", "execucao", "bitsadmin usado para baixar arquivos"),
	p(`\b(rclone|megacmd|megasync|mega-put)\b`, Alta, "T1567", "exfiltracao", "ferramenta de envio de arquivos para nuvem (comum em exfiltração)"),
	p(`\b(7z|7za|rar|winrar)(\.exe)?\s+a\s`, Media, "T1560", "exfiltracao", "compactação de arquivos por linha de comando"),
	p(`\b(ngrok|chisel|plink|frpc)(\.exe)?\b`, Alta, "T1572", "rede", "ferramenta de túnel (expõe a rede interna)"),
	p(`\b(anydesk|teamviewer|screenconnect|atera|splashtop|rustdesk)\b`, Media, "T1219", "rede", "software de acesso remoto"),
	p(`\b(xmrig|minerd|stratum\+tcp)`, Alta, "T1496", "impacto", "minerador de criptomoeda"),
	p(`\b(psexec|paexec)(svc)?(\.exe)?\b`, Media, "T1569.002", "execucao", "execução remota com PsExec"),
}

// Comandos suspeitos no Linux (cmdline, cron, systemd, históricos, arquivos de shell).
var padroesCmdLinux = []padrao{
	p(`(curl|wget)[^|;\n]{0,200}\|\s*(ba|z|da)?sh\b`, Alta, "T1105", "execucao", "download executado direto no shell"),
	p(`/dev/tcp/|/dev/udp/`, Critica, "T1059.004", "execucao", "shell reverso por /dev/tcp"),
	p(`\bnc(at)?\b[^\n]{0,80}\s-(e|c)\s`, Critica, "T1059.004", "execucao", "netcat executando shell (shell reverso)"),
	p(`\bbash\s+-i\b|\bsh\s+-i\b`, Alta, "T1059.004", "execucao", "shell interativo, comum em shell reverso"),
	p(`python[23]?\s+-c\s+.{0,200}socket`, Alta, "T1059.004", "execucao", "Python abrindo socket por linha de comando"),
	p(`base64\s+(-d|--decode)`, Media, "T1027", "execucao", "decodificação de Base64"),
	p(`chmod\s+\+?[0-7]*x?\s+/(tmp|dev/shm|var/tmp)/`, Media, "T1074.001", "execucao", "permissão de execução em arquivo de diretório temporário"),
	p(`history\s+-c|unset\s+histfile|histfile=/dev/null|export\s+histsize=0`, Alta, "T1070.003", "evasao", "apagamento ou desativação do histórico de comandos"),
	p(`rm\s+-[a-z]*r[a-z]*f?\s+/var/log|>\s*/var/log/(auth|secure|syslog|wtmp|btmp)|shred\s+.{0,40}/var/log`, Alta, "T1070.004", "evasao", "remoção ou zeramento de logs"),
	p(`\b(xmrig|minerd|cpuminer|stratum\+tcp)`, Alta, "T1496", "impacto", "minerador de criptomoeda"),
	p(`\b(rclone|megacmd|mega-put)\b`, Alta, "T1567", "exfiltracao", "ferramenta de envio de arquivos para nuvem"),
	p(`\b(ngrok|chisel|frpc|gost)\b`, Alta, "T1572", "rede", "ferramenta de túnel"),
	p(`ld_preload=|/etc/ld\.so\.preload`, Alta, "T1574.006", "persistencia", "manipulação do LD_PRELOAD"),
	p(`useradd|adduser|usermod\s+.{0,40}-a?g\s*(sudo|wheel|root)`, Media, "T1136.001", "contas", "criação de conta ou inclusão em grupo privilegiado"),
	p(`echo\s+.{0,200}>>\s*.{0,40}authorized_keys`, Alta, "T1098.004", "persistencia", "inclusão de chave SSH por linha de comando"),
}

func casar(padroes []padrao, s string) (padrao, bool) {
	var melhor padrao
	achou := false
	for _, pp := range padroes {
		if pp.re.MatchString(s) && (!achou || pp.sev > melhor.sev) {
			melhor, achou = pp, true
		}
	}
	return melhor, achou
}

// caminhoSuspeitoWindows indica pastas graváveis por usuário, usadas para staging de malware.
func caminhoSuspeitoWindows(p string) bool {
	l := strings.ToLower(strings.Trim(p, `" `))
	for _, s := range []string{`\appdata\local\temp\`, `\windows\temp\`, `\users\public\`, `\downloads\`, `\$recycle.bin\`, `\perflogs\`, `\programdata\` + "temp", `\appdata\roaming\`, `\appdata\local\` + "low"} {
		if strings.Contains(l, s) {
			return true
		}
	}
	// executável direto na raiz de ProgramData ou de um perfil de usuário
	if m, _ := regexp.MatchString(`^[a-z]:\\(programdata|users\\[^\\]+)\\[^\\]+\.(exe|dll|ps1|bat|cmd|vbs|js|hta|scr)$`, l); m {
		return true
	}
	return false
}

// caminhoSistemaWindows indica binários instalados em pastas protegidas.
func caminhoSistemaWindows(p string) bool {
	l := strings.ToLower(strings.TrimLeft(strings.Trim(p, `" `), `\?`))
	return strings.Contains(l, `:\windows\`) || strings.Contains(l, `:\program files`) || strings.HasPrefix(l, `\systemroot\`) ||
		strings.HasPrefix(l, `system32\`) || strings.HasPrefix(l, `%systemroot%`) || strings.HasPrefix(l, `%programfiles`) ||
		strings.HasPrefix(l, `"c:\program files`) || strings.Contains(l, `\windowsapps\`)
}

// caminhoSuspeitoLinux indica diretórios temporários ou incomuns para executáveis.
func caminhoSuspeitoLinux(p string) bool {
	for _, s := range []string{"/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/", "/memfd:", "/."} {
		if strings.Contains(p, s) {
			return true
		}
	}
	return false
}

var extExecutavelWindows = regexp.MustCompile(`(?i)\.(exe|dll|scr|ps1|psm1|bat|cmd|vbs|vbe|js|jse|hta|wsf|lnk|msi|jar|iso|img)$`)

// ipPublico informa se o endereço é roteável na internet.
func ipPublico(s string) bool {
	ip := net.ParseIP(strings.Trim(s, "[]"))
	if ip == nil {
		return false
	}
	return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast())
}

// tempo interpreta os formatos de data usados nas coletas.
func tempo(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, f := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05.999999-0700",
		"2006-01-02 15:04:05.0000000000", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(f, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func resumir(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
