// Package parecer monta um resumo dos achados de uma análise, troca o que
// identifica a organização por apelidos e pede a um modelo de linguagem uma
// explicação em linguagem comum. É opcional e nunca roda na coleta.
package parecer

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Classes de apelido. O apelido é a classe, um sublinhado e um número.
const (
	clMaquina   = "MAQUINA"
	clUsuario   = "USUARIO"
	clTermo     = "TERMO"
	clIPInterno = "IP_INTERNO"
	clIPExterno = "IP_EXTERNO"
	clDominio   = "DOMINIO"
	clEmail     = "EMAIL"
	clMAC       = "MAC"
	clSID       = "SID"
	clHash      = "HASH"
	clArquivo   = "ARQ"
)

// Durante a troca, cada trecho já resolvido vira uma ficha (um número entre
// dois caracteres de uso privado), para que uma regra posterior não mexa no
// que uma anterior decidiu. As fichas são desfeitas no fim.
const (
	fichaIni = ''
	fichaFim = ''
)

// Apelidos guarda a tabela de troca. A tabela de volta fica só na máquina de
// quem roda o comando.
type Apelidos struct {
	porReal map[string]string // classe + "\x00" + valor em minúsculas -> apelido
	volta   map[string]string // apelido -> valor real
	conta   map[string]int
	termos  map[string]string // valor em minúsculas -> classe (máquina, usuário, termo)
	reTermo *regexp.Regexp
}

// NovosApelidos devolve uma tabela vazia.
func NovosApelidos() *Apelidos {
	return &Apelidos{porReal: map[string]string{}, volta: map[string]string{}, conta: map[string]int{}, termos: map[string]string{}}
}

// Contas e nomes que existem em qualquer máquina: não identificam ninguém e
// ajudam o modelo a entender o achado.
var nomesGenericos = map[string]bool{
	"root": true, "admin": true, "administrator": true, "administrador": true, "system": true, "sistema": true,
	"guest": true, "convidado": true, "nobody": true, "daemon": true, "www-data": true, "public": true,
	"default": true, "defaultuser0": true, "all users": true, "default user": true, "users": true, "user": true,
	"localhost": true, "local service": true, "network service": true, "localservice": true, "networkservice": true,
	"usuario": true, "usuário": true, "unknown": true, "desconhecido": true, "null": true, "none": true,
	"true": true, "false": true, "nt authority": true, "authority": true, "builtin": true, "todos": true,
	"sshd": true, "mysql": true, "postgres": true, "nginx": true, "apache": true, "bin": true, "sys": true,
	"administrators": true, "administradores": true, "usuarios": true, "usuários": true, "remote desktop users": true,
	"domain admins": true, "domain users": true, "everyone": true, "localsystem": true, "window manager": true,
	"anonymous": true, "anonymous logon": true, "wdagutilityaccount": true, "trustedinstaller": true,
}

func (a *Apelidos) apelido(classe, real string) string { return a.apelidoDe(classe, real, real) }

// apelidoDe dá o apelido de uma chave e guarda, para a volta, o valor real
// que o apelido substitui (num caminho, só o trecho trocado).
func (a *Apelidos) apelidoDe(classe, chave, real string) string {
	chave = classe + "\x00" + strings.ToLower(chave)
	if ap, ok := a.porReal[chave]; ok {
		return ap
	}
	a.conta[classe]++
	ap := classe + "_" + strconv.Itoa(a.conta[classe])
	a.porReal[chave], a.volta[ap] = ap, real
	return ap
}

// AdicionarTermo registra um nome que deve ser trocado onde aparecer como
// palavra inteira: máquina, usuário ou termo informado pela equipe.
func (a *Apelidos) AdicionarTermo(classe, real string) {
	real = strings.TrimSpace(real)
	baixo := strings.ToLower(real)
	if len([]rune(real)) < 3 || nomesGenericos[baixo] || strings.ContainsAny(real, "\n") {
		return
	}
	if _, ja := a.termos[baixo]; ja {
		return
	}
	a.termos[baixo], a.reTermo = classe, nil
	a.apelido(classe, real)
}

// AdicionarMaquina registra o nome da máquina e, se for nome completo, também
// a primeira parte.
func (a *Apelidos) AdicionarMaquina(nome string) {
	a.AdicionarTermo(clMaquina, nome)
	if i := strings.IndexByte(nome, '.'); i > 0 {
		a.AdicionarTermo(clMaquina, nome[:i])
	}
}

// AdicionarOculto registra um termo que a equipe quer fora do texto enviado
// (nome da empresa, de um sistema interno).
func (a *Apelidos) AdicionarOculto(termo string) { a.AdicionarTermo(clTermo, termo) }

var (
	reUsuarioLinux  = regexp.MustCompile(`/home/([A-Za-z0-9._-]+)`)
	reUsuarioWin    = regexp.MustCompile(`(?i)[\\/]{1,2}(?:Users|Usuarios|Usuários|Documents and Settings)[\\/]{1,2}([^\\/:*?"<>|\r\n]+)`)
	reUsuarioFrase  = regexp.MustCompile(`(?i)\bconta(?: de usu[aá]rio)?(?: \p{L}+){0,2}\s*[:=]\s*["']?([A-Za-z0-9._$@-]{3,64})|\busu[aá]rio (?:criado|adicionado|removido|novo|bloqueado|apagado)\s*[:=]\s*["']?([A-Za-z0-9._$@-]{3,64})|\b(?:logons?|logins?|sess[aã]o|sess[oõ]es) (?:para|de|do usu[aá]rio|da conta)\s+["']?([A-Za-z0-9._$@-]{3,64})|\b(?:pel[oa]|d[oa]|para [oa]) (?:usu[aá]rio|conta)\s+["']?([A-Za-z0-9._$@-]{3,64})`)
	reUsuarioCmd    = regexp.MustCompile(`(?i)\b(?:useradd|adduser|usermod|userdel|deluser|passwd|chage)\b(?:\s+-\S+(?:\s+[^-\s]\S*)?)*\s+([A-Za-z0-9._-]{3,64})|\bnet\s+user\s+([^\s/"']{3,64})|\bsudo\s+-u\s+([A-Za-z0-9._-]{3,64})|\bsu\s+(?:-l?\s+)?([A-Za-z0-9._-]{3,64})`)
	reUsuarioCampo  = regexp.MustCompile(`(?i)\b(?:user(?:name)?|acct|account|login|logname|uid_nome|auid_nome|TargetUserName|SubjectUserName)\b["']?\s*[:=]\s*\\?["']?([A-Za-z0-9._$@-]{3,64})|\b(?:usu[aá]rio|conta)["']?\s*(?:=|"\s*:)\s*\\?["']?([A-Za-z0-9._$@-]{3,64})`)
	reNomeDeArquivo = regexp.MustCompile(`(?i)\.(?:exe|dll|sys|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|sh|py|pl|rb|php|lnk|zip|rar|7z|tmp|dat|log|txt|pf|scr|com|msi|jar|iso|img|doc|docx|xls|xlsx|pdf|so|elf|bin|conf|service|timer)$`)
)

// Aprender procura no texto nomes de usuário em lugares conhecidos (pasta
// pessoal, campos de registro) e os põe na tabela, para que sejam trocados
// também onde aparecem soltos.
func (a *Apelidos) Aprender(texto string) {
	for _, re := range []*regexp.Regexp{reUsuarioLinux, reUsuarioWin, reUsuarioCampo, reUsuarioFrase, reUsuarioCmd} {
		for _, m := range re.FindAllStringSubmatch(texto, -1) {
			for _, nome := range m[1:] {
				nome = strings.TrimRight(nome, ".$-")
				if nome == "" || strings.HasPrefix(nome, "-") || reSoNumero.MatchString(nome) || reNomeDeArquivo.MatchString(nome) {
					continue
				}
				a.AdicionarTermo(clUsuario, nome)
			}
		}
	}
}

// substituir aplica f a cada ocorrência de re, com os grupos.
func substituir(re *regexp.Regexp, s string, f func(m []string) string) string {
	var b strings.Builder
	fim := 0
	for _, idx := range re.FindAllStringSubmatchIndex(s, -1) {
		m := make([]string, len(idx)/2)
		for i := range m {
			if idx[2*i] >= 0 {
				m[i] = s[idx[2*i]:idx[2*i+1]]
			}
		}
		b.WriteString(s[fim:idx[0]])
		b.WriteString(f(m))
		fim = idx[1]
	}
	b.WriteString(s[fim:])
	return b.String()
}

var (
	reSoNumero = regexp.MustCompile(`^[0-9.:-]+$`)
	// Senha, token e chave em texto livre nunca seguem, nem como apelido.
	reSegredo     = regexp.MustCompile(`(?i)\b(senhas?|passwords?|passwd|pwd|pass|secret|segredo|token|api[_-]?key|access[_-]?key|chave|authorization|bearer)\b(["']?\s*[:=]\s*["']?|\s+)([^\s"',;]+)`)
	reSenhaNet    = regexp.MustCompile(`(?i)\b(net\s+user\s+\S+\s+)([^\s/]\S*)`)
	segredoOculto = "[segredo omitido]"
	reURL         = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]{1,15})://([^\s/"'<>\\]+)(/[^\s"'<>\\]*)?`)
	reEmail       = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+`)
	reMAC         = regexp.MustCompile(`\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b`)
	reIPv4        = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reIPv6        = regexp.MustCompile(`(?i)[0-9a-f:]{3,39}`)
	reSID         = regexp.MustCompile(`\bS-1-5-21(?:-\d+){3,5}\b`)
	reHash        = regexp.MustCompile(`\b[0-9A-Fa-f]{32,128}\b`)
	reUNC         = regexp.MustCompile(`(?:^|[^\\A-Za-z0-9:])(\\{2,4})([A-Za-z0-9._$\x{E000}\x{E001}-]+)(\\{1,2}[^\s"'<>|]+)`)
	reWin         = regexp.MustCompile(`(?i)(\b[a-z]:|\\{1,2}VOLUME\{[0-9a-f-]+\})((?:\\{1,2}[^\\/:*?"<>|\r\n\t]+)*\\{1,2}(?:[^\\/:*?"<>|\r\n\t]*?\.[A-Za-z][A-Za-z0-9]{1,4}\b|[^\\/:*?"<>|\s,;)']*))`)
	reUnix        = regexp.MustCompile(`(^|[\s"'=:(\[,>;|&` + "`" + `])((?:/[A-Za-z0-9._@%+~\x{E000}\x{E001}-]+){2,}/?)`)
	reDom         = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|br|gov|edu|mil|int|info|biz|io|co|me|dev|app|cloud|site|online|xyz|top|club|shop|live|tech|ru|cn|su|tk|cc|ws|pw|onion|local|lan|corp|internal|intra|intranet|home|us|uk|de|fr|es|pt|it|nl|ar|mx|eu)\b`)
	reFicha       = regexp.MustCompile(`\x{E000}(\d+)\x{E001}`)
)

// Trocar devolve o texto com máquinas, usuários, endereços, domínios, hashes
// e caminhos trocados por apelidos.
func (a *Apelidos) Trocar(texto string) string {
	var fichas []string
	ficha := func(s string) string {
		fichas = append(fichas, s)
		return string(fichaIni) + strconv.Itoa(len(fichas)-1) + string(fichaFim)
	}
	// Um texto que já traga os caracteres das fichas não pode confundir a troca.
	s := strings.Map(func(r rune) rune {
		if r == fichaIni || r == fichaFim {
			return -1
		}
		return r
	}, texto)

	ip := func(v string) (string, bool) {
		e, err := netip.ParseAddr(v)
		if err != nil {
			return "", false
		}
		e = e.Unmap()
		switch {
		case e.IsLoopback(), e.IsUnspecified(), v == "255.255.255.255":
			return v, true
		case e.IsPrivate(), e.IsLinkLocalUnicast(), netip.MustParsePrefix("100.64.0.0/10").Contains(e):
			return a.apelido(clIPInterno, e.String()), true
		}
		return a.apelido(clIPExterno, e.String()), true
	}
	servidor := func(h string) string {
		h = strings.Trim(h, "[]")
		if v, ok := ip(h); ok {
			return v
		}
		if nomesGenericos[strings.ToLower(h)] {
			return h
		}
		// O nome visto num endereço passa a ser trocado também onde aparece solto.
		classe := clDominio
		if !strings.Contains(h, ".") {
			classe = clMaquina
		}
		a.AdicionarTermo(classe, h)
		return a.apelido(classe, h)
	}

	s = substituir(reSegredo, s, func(m []string) string {
		if !strings.ContainsAny(m[2], ":=") && !strings.EqualFold(m[1], "bearer") { // "senha errada" não é segredo; "senha=x" é
			return m[0]
		}
		return m[1] + m[2] + ficha(segredoOculto)
	})
	s = substituir(reSenhaNet, s, func(m []string) string { return m[1] + ficha(segredoOculto) })
	s = substituir(reURL, s, func(m []string) string {
		h, porta := m[2], ""
		if i := strings.LastIndexByte(h, '@'); i >= 0 { // usuário e senha na URL não seguem
			h = h[i+1:]
		}
		if i := strings.LastIndexByte(h, ':'); i > 0 && (strings.Count(h, ":") == 1 || h[i-1] == ']') {
			h, porta = h[:i], h[i:]
		}
		resto := ""
		if len(m[3]) > 1 {
			resto = "/…"
		}
		return ficha(m[1] + "://" + servidor(h) + porta + resto)
	})
	s = substituir(reEmail, s, func(m []string) string { return ficha(a.apelido(clEmail, m[0])) })
	s = substituir(reMAC, s, func(m []string) string { return ficha(a.apelido(clMAC, m[0])) })
	s = substituir(reIPv4, s, func(m []string) string {
		if v, ok := ip(m[0]); ok {
			return ficha(v)
		}
		return m[0]
	})
	s = substituir(reIPv6, s, func(m []string) string {
		v, resto := m[0], ""
		if strings.Count(v, ":") < 2 {
			return v
		}
		for i := 0; i < 2; i++ {
			if r, ok := ip(v); ok {
				return ficha(r) + resto
			}
			if !strings.HasSuffix(v, ":") || strings.HasSuffix(v, "::") {
				break
			}
			v, resto = v[:len(v)-1], ":"+resto
		}
		return m[0]
	})
	s = substituir(reSID, s, func(m []string) string { return ficha(a.apelido(clSID, m[0])) })
	s = substituir(reHash, s, func(m []string) string { return ficha(a.apelido(clHash, m[0])) })
	s = substituir(reUNC, s, func(m []string) string {
		antes := m[0][:len(m[0])-len(m[1])-len(m[2])-len(m[3])]
		srv := m[2]
		if !strings.ContainsRune(srv, fichaIni) {
			srv = servidor(srv)
		}
		return antes + ficha(`\\`+srv+`\`+a.apelidoDe(clArquivo, m[0][len(antes):], strings.TrimLeft(m[3], `\`))+extensao(m[3]))
	})
	s = substituir(reWin, s, func(m []string) string { return ficha(a.caminhoWindows(m[1], m[2])) })
	s = substituir(reUnix, s, func(m []string) string { return m[1] + ficha(a.caminhoUnix(m[2])) })
	s = substituir(reDom, s, func(m []string) string { return ficha(a.apelido(clDominio, m[0])) })
	s = a.trocarTermos(s, func(classe, real string) string { return ficha(a.apelido(classe, real)) })

	for i := 0; i < 4 && strings.ContainsRune(s, fichaIni); i++ { // ficha dentro de ficha (endereço num caminho)
		s = substituir(reFicha, s, func(m []string) string {
			n, _ := strconv.Atoi(m[1])
			if n < len(fichas) {
				return fichas[n]
			}
			return ""
		})
	}
	// Última passada: o que foi mantido de propósito (uma extensão, um nome de
	// programa) pode coincidir com um nome registrado.
	return a.trocarTermos(s, a.apelido)
}

func palavra(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' }

// trocarTermos acha os nomes registrados quando aparecem como palavra inteira.
func (a *Apelidos) trocarTermos(s string, f func(classe, real string) string) string {
	if len(a.termos) == 0 {
		return s
	}
	if a.reTermo == nil {
		nomes := make([]string, 0, len(a.termos))
		for t := range a.termos {
			nomes = append(nomes, regexp.QuoteMeta(t))
		}
		sort.Slice(nomes, func(i, j int) bool {
			if len(nomes[i]) != len(nomes[j]) {
				return len(nomes[i]) > len(nomes[j])
			}
			return nomes[i] < nomes[j]
		})
		a.reTermo = regexp.MustCompile("(?i)(?:" + strings.Join(nomes, "|") + ")")
	}
	var b strings.Builder
	fim := 0
	for _, idx := range a.reTermo.FindAllStringIndex(s, -1) {
		antes, _ := ultimaRuna(s[:idx[0]])
		depois, _ := primeiraRuna(s[idx[1]:])
		real := s[idx[0]:idx[1]]
		if palavra(antes) || palavra(depois) {
			continue
		}
		// Nome curto no meio de um nome composto ("lab" em "meu-lab-x") quase nunca é o usuário.
		if len(real) < 5 && (antes == '-' || depois == '-') {
			continue
		}
		b.WriteString(s[fim:idx[0]])
		b.WriteString(f(a.termos[strings.ToLower(real)], real))
		fim = idx[1]
	}
	b.WriteString(s[fim:])
	return b.String()
}

func ultimaRuna(s string) (rune, bool) {
	rs := []rune(s[max(0, len(s)-4):])
	if len(rs) == 0 {
		return ' ', false
	}
	return rs[len(rs)-1], true
}

func primeiraRuna(s string) (rune, bool) {
	for _, r := range s {
		return r, true
	}
	return ' ', false
}

// extensao devolve a extensão do último nome, com o ponto, quando é curta e
// simples; ela diz muito sobre o arquivo e nada sobre a organização.
func extensao(caminho string) string {
	nome := caminho[strings.LastIndexAny(caminho, `/\`)+1:]
	i := strings.LastIndexByte(nome, '.')
	if i <= 0 || len(nome)-i > 6 || len(nome)-i < 2 {
		return ""
	}
	for _, r := range nome[i+1:] {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return ""
		}
	}
	return nome[i:]
}

// Pastas que existem em qualquer instalação. O que vem depois delas é
// trocado; nas pastas de programas do sistema, o nome do programa fica.
var (
	raizesUnix = []string{
		"/tmp", "/var/tmp", "/dev/shm", "/dev/tcp", "/dev/udp", "/dev", "/proc", "/sys", "/run", "/boot",
		"/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/systemd/system",
		"/etc/systemd/user", "/etc/init.d", "/etc/ssh", "/etc/sudoers.d", "/etc/profile.d", "/etc/pam.d", "/etc/udev/rules.d",
		"/etc/xdg/autostart", "/etc", "/var/spool/cron/crontabs", "/var/spool/cron", "/var/www/html", "/var/www", "/var/log",
		"/var/lib", "/var/run", "/var", "/usr/local/bin", "/usr/local/sbin", "/usr/local/lib", "/usr/local", "/usr/bin",
		"/usr/sbin", "/usr/lib/systemd/system", "/usr/lib", "/usr/share", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt",
		"/root", "/home", "/mnt", "/media", "/srv",
	}
	programasUnix = map[string]bool{"/usr/bin": true, "/usr/sbin": true, "/bin": true, "/sbin": true}
	inteirasUnix  = map[string]bool{"/proc": true, "/sys": true, "/dev": true}
	arquivosEtc   = map[string]bool{
		"passwd": true, "shadow": true, "group": true, "gshadow": true, "crontab": true, "anacrontab": true, "sudoers": true,
		"rc.local": true, "ld.so.preload": true, "hosts": true, "profile": true, "bash.bashrc": true, "environment": true,
		"fstab": true, "resolv.conf": true, "sshd_config": true, "ssh_config": true, "authorized_keys": true, "shells": true,
	}
	pessoaisUnix = []string{
		".ssh/authorized_keys", ".ssh/authorized_keys2", ".ssh/config", ".ssh/known_hosts", ".ssh", ".bashrc", ".bash_profile",
		".bash_login", ".bash_logout", ".profile", ".zshrc", ".zprofile", ".bash_history", ".zsh_history", ".config/autostart",
		".config/systemd/user", ".config", ".local/share", ".local/bin", ".local", ".cache", "Downloads", "Desktop", "Documents",
	}
	raizesWin = []string{
		`windows\system32\windowspowershell\v1.0`, `windows\system32\wbem`, `windows\system32\tasks`, `windows\system32\drivers`,
		`windows\system32\config`, `windows\system32\winevt\logs`, `windows\system32`, `windows\syswow64`, `windows\temp`,
		`windows\tasks`, `windows\prefetch`, `windows`, `programdata\microsoft\windows\start menu\programs\startup`, `programdata`,
		`program files (x86)`, `program files`, `users\public`, `users`, `perflogs`, `$recycle.bin`, `temp`, `tmp`,
	}
	programasWin = map[string]bool{`windows\system32\windowspowershell\v1.0`: true, `windows\system32\wbem`: true, `windows\system32`: true, `windows\syswow64`: true, `windows`: true}
	pessoaisWin  = []string{
		`appdata\roaming\microsoft\windows\start menu\programs\startup`, `appdata\roaming\microsoft\windows\recent`,
		`appdata\local\temp`, `appdata\local\microsoft`, `appdata\roaming\microsoft`, `appdata\locallow`, `appdata\local`,
		`appdata\roaming`, `appdata`, `desktop`, `downloads`, `documents`, `ntuser.dat`,
	}
)

func soFichaOuNumero(seg string) bool {
	if seg == "" {
		return false
	}
	resto := reFicha.ReplaceAllString(seg, "")
	for _, r := range resto {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// resto troca o que sobra de um caminho depois da parte conhecida. Segmentos
// que são só número ou endereço já trocado ficam.
func (a *Apelidos) resto(segs []string, sep, inteiro string, programa bool) string {
	var b strings.Builder
	for len(segs) > 0 && soFichaOuNumero(segs[0]) {
		b.WriteString(sep + segs[0])
		segs = segs[1:]
	}
	if len(segs) == 0 {
		return b.String()
	}
	if programa && len(segs) == 1 {
		return b.String() + sep + segs[0]
	}
	return b.String() + sep + a.apelidoDe(clArquivo, inteiro, strings.Join(segs, sep)) + extensao(segs[len(segs)-1])
}

func (a *Apelidos) usuario(nome string) string {
	if nomesGenericos[strings.ToLower(nome)] || strings.ContainsRune(nome, fichaIni) {
		return nome
	}
	a.AdicionarTermo(clUsuario, nome)
	return a.apelido(clUsuario, nome)
}

func (a *Apelidos) caminhoUnix(p string) string {
	barra := ""
	if strings.HasSuffix(p, "/") {
		p, barra = strings.TrimSuffix(p, "/"), "/"
	}
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if segs[0] == "home" && len(segs) >= 2 {
		base := "/home/" + a.usuario(segs[1])
		rel := strings.Join(segs[2:], "/")
		for _, c := range pessoaisUnix {
			if rel == c || strings.HasPrefix(rel, c+"/") {
				n := strings.Count(c, "/") + 1
				return base + "/" + c + a.resto(segs[2+n:], "/", p, false) + barra
			}
		}
		return base + a.resto(segs[2:], "/", p, false) + barra
	}
	for _, r := range raizesUnix {
		if p == r || strings.HasPrefix(p, r+"/") {
			n := strings.Count(r, "/")
			sobra := segs[n:]
			if inteirasUnix[r] || r == "/root" && len(sobra) > 0 && strings.HasPrefix(sobra[0], ".") && len(sobra) == 1 {
				return p + barra
			}
			if r == "/etc" && len(sobra) == 1 && arquivosEtc[sobra[0]] || r == "/etc/ssh" && len(sobra) == 1 && arquivosEtc[sobra[0]] {
				return p + barra
			}
			return r + a.resto(sobra, "/", p, programasUnix[r]) + barra
		}
	}
	return a.resto(segs, "/", p, false) + barra
}

func (a *Apelidos) caminhoWindows(unidade, cauda string) string {
	inteiro := unidade + cauda
	segs := strings.FieldsFunc(cauda, func(r rune) bool { return r == '\\' })
	if len(segs) == 0 {
		return unidade + `\`
	}
	baixo := strings.ToLower(strings.Join(segs, `\`))
	if strings.HasPrefix(baixo, `users\`) && len(segs) >= 2 && !nomesGenericos[strings.ToLower(segs[1])] {
		base := unidade + `\` + segs[0] + `\` + a.usuario(segs[1])
		rel := strings.ToLower(strings.Join(segs[2:], `\`))
		for _, c := range pessoaisWin {
			if rel == c || strings.HasPrefix(rel, c+`\`) {
				n := strings.Count(c, `\`) + 1
				return base + `\` + strings.Join(segs[2:2+n], `\`) + a.resto(segs[2+n:], `\`, inteiro, false)
			}
		}
		return base + a.resto(segs[2:], `\`, inteiro, false)
	}
	for _, r := range raizesWin {
		if baixo == r || strings.HasPrefix(baixo, r+`\`) {
			n := strings.Count(r, `\`) + 1
			return unidade + `\` + strings.Join(segs[:n], `\`) + a.resto(segs[n:], `\`, inteiro, programasWin[r])
		}
	}
	return unidade + a.resto(segs, `\`, inteiro, false)
}

var reApelido = regexp.MustCompile(`\b(?:MAQUINA|USUARIO|TERMO|IP_INTERNO|IP_EXTERNO|DOMINIO|EMAIL|MAC|SID|HASH|ARQ)_\d+\b`)

// Voltar troca os apelidos de um texto pelos valores reais. Serve para a
// resposta do modelo, que fica na máquina da equipe.
func (a *Apelidos) Voltar(texto string) string {
	return reApelido.ReplaceAllStringFunc(texto, func(ap string) string {
		real, ok := a.volta[ap]
		if !ok {
			return ap
		}
		if strings.HasPrefix(ap, clArquivo+"_") { // o apelido fica no lugar do fim do caminho, sem a extensão
			if e := extensao(real); e != "" {
				real = strings.TrimSuffix(real, e)
			}
		}
		return real
	})
}

// Tabela devolve a tabela de volta (apelido -> valor real).
func (a *Apelidos) Tabela() map[string]string {
	t := make(map[string]string, len(a.volta))
	for k, v := range a.volta {
		t[k] = v
	}
	return t
}

// Total é o número de valores diferentes trocados.
func (a *Apelidos) Total() int { return len(a.volta) }

// Conferir procura no texto pronto para envio qualquer valor real da tabela
// (menos trechos de caminho, que são trocados por construção e podem ser
// palavras comuns). Devolve as classes e os apelidos do que achou, nunca o
// valor. Texto com vazamento não é enviado.
func (a *Apelidos) Conferir(texto string) []string {
	var achou []string
	baixo := strings.ToLower(texto)
	for ap, real := range a.volta {
		classe := ap[:strings.LastIndexByte(ap, '_')]
		switch classe {
		case clArquivo:
			continue
		case clMaquina, clUsuario, clTermo:
			if _, registrado := a.termos[strings.ToLower(real)]; !registrado {
				continue // nome de uma ou duas letras: trocado no lugar, mas não dá para procurar solto
			}
			vazou := false
			a2 := &Apelidos{termos: map[string]string{strings.ToLower(real): classe}}
			a2.trocarTermos(texto, func(string, string) string { vazou = true; return "" })
			if vazou {
				achou = append(achou, ap)
			}
		default:
			if len(real) >= 4 && strings.Contains(baixo, strings.ToLower(real)) {
				achou = append(achou, ap)
			}
		}
	}
	sort.Strings(achou)
	return achou
}

func (a *Apelidos) String() string { return fmt.Sprintf("%d apelidos", a.Total()) }
