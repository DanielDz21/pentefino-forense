package analysis

import (
	"net"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Acessos: quem entrou nesta máquina vindo de outra, e para onde esta máquina
// tentou ir. É a tabela que o "consolidar" cruza entre as coletas para montar
// o mapa do incidente.

// Acesso é um logon vindo de outro endereço (entrada) ou uma tentativa de
// usar credenciais em outra máquina (saída).
type Acesso struct {
	Horario   time.Time `json:"horario_utc"`
	Sentido   string    `json:"sentido"`           // "entrada" ou "saída"
	Outro     string    `json:"outro"`             // endereço ou nome da outra ponta, como o registro traz
	Estacao   string    `json:"estacao,omitempty"` // nome que a outra ponta informou (Windows)
	Conta     string    `json:"conta"`
	Protocolo string    `json:"protocolo"` // "RDP", "rede", "SSH", "credencial explícita"...
	Sucesso   bool      `json:"sucesso"`
	Fonte     string    `json:"fonte"` // de onde veio o registro
	Arquivo   string    `json:"arquivo"`
}

const maxAcessos = 200000

var (
	reAcessoSSH      = regexp.MustCompile(`sshd(?:-session)?\[\d+\]: (Accepted|Failed) (\S+) for (invalid user )?(\S+) from (\S+) port \d+`)
	reSyslogClassico = regexp.MustCompile(`^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) `)
)

// enderecoLocal diz se a origem é a própria máquina ou não é um endereço.
func enderecoLocal(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "", "-", "local", "localhost", "::1", "0.0.0.0", "::", "127.0.0.1":
		return true
	}
	return strings.HasPrefix(s, "127.") || strings.HasPrefix(s, "fe80:")
}

// limparEndereco tira o prefixo de IPv4 mapeado em IPv6 e os colchetes.
func limparEndereco(s string) string {
	s = strings.Trim(strings.TrimSpace(s), "[]")
	return strings.TrimPrefix(strings.ToLower(s), "::ffff:")
}

// acessosWindows lê os logons do CSV de eventos-chave.
//
// Posição dos campos (ordem das propriedades do evento, a mesma do Dados):
//
//	4624: 5 conta, 6 domínio, 8 tipo de logon, 11 estação, 18 endereço
//	4625: 5 conta, 6 domínio, 10 tipo de logon, 13 estação, 19 endereço
//	4648: 1 conta que agiu, 5 conta usada, 6 domínio, 8 servidor de destino, 12 endereço
//	Sessões de terminal 21 e 25: 0 conta, 2 endereço
func acessosWindows(c *Coleta) []Acesso {
	const arq = "logs/eventos_chave.csv"
	var as []Acesso
	host := strings.ToLower(c.Manifest.Hostname)
	for _, r := range c.CSV(arq) {
		if len(as) >= maxAcessos {
			break
		}
		campos := strings.Split(r["Dados"], " | ")
		campo := func(i int) string {
			if i < len(campos) {
				return strings.TrimSpace(campos[i])
			}
			return ""
		}
		conta := func(nome, dominio string) string {
			if dominio == "" || dominio == "-" || strings.EqualFold(dominio, host) || strings.EqualFold(dominio, "workgroup") {
				return nome
			}
			return dominio + `\` + nome
		}
		t := tempo(r["HorarioUTC"])
		if t.IsZero() {
			continue
		}
		id, log := r["Id"], r["Log"]
		switch {
		case log == "Security" && (id == "4624" || id == "4625"):
			tipo, estacao, origem := campo(8), campo(11), campo(18)
			if id == "4625" {
				tipo, estacao, origem = campo(10), campo(13), campo(19)
			}
			proto := map[string]string{"3": "rede", "10": "RDP", "8": "rede (senha em texto claro)"}[tipo]
			nome := campo(5)
			origem = limparEndereco(origem)
			if proto == "" || enderecoLocal(origem) || nome == "" || strings.HasSuffix(nome, "$") || strings.EqualFold(nome, "ANONYMOUS LOGON") {
				continue
			}
			if estacao == "-" {
				estacao = ""
			}
			as = append(as, Acesso{Horario: t, Sentido: "entrada", Outro: origem, Estacao: estacao, Conta: conta(nome, campo(6)), Protocolo: proto,
				Sucesso: id == "4624", Fonte: "evento " + id, Arquivo: arq})
		case log == "Security" && id == "4648":
			destino := campo(8)
			if enderecoLocal(destino) || strings.EqualFold(destino, host) || strings.HasSuffix(campo(1), "$") || campo(5) == "" {
				continue
			}
			as = append(as, Acesso{Horario: t, Sentido: "saída", Outro: strings.ToLower(destino), Conta: conta(campo(5), campo(6)), Protocolo: "credencial explícita",
				Sucesso: true, Fonte: "evento 4648", Arquivo: arq})
		case strings.Contains(log, "TerminalServices-LocalSessionManager") && (id == "21" || id == "25"):
			origem := limparEndereco(campo(2))
			if enderecoLocal(origem) || campo(0) == "" {
				continue
			}
			as = append(as, Acesso{Horario: t, Sentido: "entrada", Outro: origem, Conta: campo(0), Protocolo: "RDP", Sucesso: true,
				Fonte: "sessão de terminal " + id, Arquivo: arq})
		}
	}
	return semRepetidos(as)
}

// acessosLinux junta os logins do sshd (auth.log, secure e journal) e as
// sessões do wtmp e do btmp que trazem endereço de origem.
func acessosLinux(c *Coleta, al *ArtefatosLinux) []Acesso {
	var as []Acesso
	fim := c.Manifest.Finished
	if fim.IsZero() {
		fim = time.Now()
	}
	arqs := append(c.Arquivos("arquivos/var/log/auth.log*"), c.Arquivos("arquivos/var/log/secure*")...)
	arqs = append(arqs, "logs/journal_7d.txt")
	for _, arq := range arqs {
		if strings.HasSuffix(arq, ".gz") || !c.Existe(arq) {
			continue
		}
		for _, l := range c.Linhas(arq) {
			if len(as) >= maxAcessos {
				break
			}
			m := reAcessoSSH.FindStringSubmatch(l)
			if m == nil || enderecoLocal(m[5]) {
				continue
			}
			t := horarioSyslog(l, fim)
			if t.IsZero() {
				continue
			}
			as = append(as, Acesso{Horario: t, Sentido: "entrada", Outro: limparEndereco(m[5]), Conta: m[4], Protocolo: "SSH", Sucesso: m[1] == "Accepted",
				Fonte: "sshd (" + m[2] + ")", Arquivo: arq})
		}
	}
	if al != nil {
		for _, s := range al.Sessoes {
			origem := s.Endereco
			if origem == "" {
				origem = s.Origem
			}
			origem = limparEndereco(origem)
			if (s.Tipo != "login" && s.Tipo != "login com falha") || enderecoLocal(origem) || strings.HasPrefix(origem, ":") || s.Usuario == "" || len(as) >= maxAcessos {
				continue // origem ":0" e parecidas são telas locais
			}
			as = append(as, Acesso{Horario: s.Horario, Sentido: "entrada", Outro: origem, Conta: s.Usuario, Protocolo: "SSH", Sucesso: s.Tipo == "login",
				Fonte: "sessão (" + baseNome(strings.ReplaceAll(s.Arquivo, "/", `\`)) + ")", Arquivo: s.Arquivo})
		}
	}
	return semRepetidos(as)
}

// horarioSyslog lê o horário do começo de uma linha de log: ISO 8601 (journal
// e rsyslog novo) ou o formato clássico sem ano ("Jan  2 15:04:05"), que é
// tratado como UTC e recebe o ano da coleta (ou o anterior, se cair no futuro).
func horarioSyslog(l string, coleta time.Time) time.Time {
	if m := reJournalTS.FindStringSubmatch(l); m != nil {
		for _, f := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999-0700", "2006-01-02T15:04:05-0700"} {
			if t, err := time.Parse(f, m[1]); err == nil {
				return t.UTC()
			}
		}
	}
	if reSyslogClassico.MatchString(l) && len(l) >= 15 {
		if t, err := time.Parse("Jan _2 15:04:05", l[:15]); err == nil {
			t = t.AddDate(coleta.Year(), 0, 0)
			if t.After(coleta.Add(24 * time.Hour)) {
				t = t.AddDate(-1, 0, 0)
			}
			return t.UTC()
		}
	}
	return time.Time{}
}

// semRepetidos ordena por horário e tira o mesmo acesso contado duas vezes
// (auth.log e journal, 4624 e sessão de terminal): mesma ponta, conta e
// resultado dentro de 5 segundos.
func semRepetidos(as []Acesso) []Acesso {
	sort.SliceStable(as, func(i, j int) bool { return as[i].Horario.Before(as[j].Horario) })
	ultimo := map[string]time.Time{}
	sai := as[:0]
	for _, a := range as {
		c := a.Conta
		if i := strings.LastIndexByte(c, '\\'); i >= 0 {
			c = c[i+1:]
		}
		k := a.Sentido + "|" + a.Outro + "|" + strings.ToLower(c) + "|" + map[bool]string{true: "s", false: "f"}[a.Sucesso]
		if t, ok := ultimo[k]; ok && a.Horario.Sub(t) <= 5*time.Second {
			continue
		}
		ultimo[k] = a.Horario
		sai = append(sai, a)
	}
	return sai
}

// enderecosDoHost devolve os endereços das interfaces da máquina coletada,
// sem máscara e sem os locais.
func enderecosDoHost(host map[string]any) []string {
	var ips []string
	ifs, _ := host["interfaces"].([]any)
	for _, it := range ifs {
		mp, _ := it.(map[string]any)
		addrs, _ := mp["enderecos"].([]any)
		for _, a := range addrs {
			s, _ := a.(string)
			if i := strings.IndexByte(s, '/'); i >= 0 {
				s = s[:i]
			}
			s = limparEndereco(s)
			if !enderecoLocal(s) {
				ips = append(ips, s)
			}
		}
	}
	return ips
}

// enderecoInterno diz se o endereço é de rede privada (RFC 1918, RFC 4193) ou
// se é um nome, que só pode ser da rede interna.
func enderecoInterno(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return true
	}
	return ip.IsPrivate() || ip.IsLinkLocalUnicast()
}
