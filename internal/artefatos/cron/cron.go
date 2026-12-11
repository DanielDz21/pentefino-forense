// Package cron interpreta linhas de crontab e do anacrontab para descobrir
// quais programas cada agendamento executa.
//
// A leitura é propositalmente simples: não é um interpretador de shell. Ela
// separa o agendamento do comando, divide o comando nos operadores do shell e
// aponta, em cada trecho, o arquivo executado: a primeira palavra, ou o
// arquivo entregue a um interpretador (bash, python) ou a um utilitário que
// só repassa a execução (sudo, nice, timeout, flock).
package cron

import (
	"path"
	"regexp"
	"strings"
)

// Formato é a disposição dos campos de um arquivo de agendamento.
type Formato int

const (
	// DeUsuario é o crontab de um usuário: cinco campos de horário e o comando.
	DeUsuario Formato = iota
	// DeSistema é o /etc/crontab e os arquivos de /etc/cron.d: há um campo com
	// o usuário entre o horário e o comando.
	DeSistema
	// Anacron é o /etc/anacrontab: período, atraso, identificador e comando.
	Anacron
)

// FormatoDe devolve o formato de um arquivo de agendamento pelo caminho. O
// segundo valor é falso quando o arquivo não é uma tabela de agendamentos
// (os scripts de /etc/cron.daily e semelhantes são programas inteiros).
func FormatoDe(caminho string) (Formato, bool) {
	c := "/" + strings.TrimLeft(strings.ReplaceAll(caminho, `\`, "/"), "/")
	switch {
	case strings.HasSuffix(c, "/etc/anacrontab"):
		return Anacron, true
	case strings.HasSuffix(c, "/etc/crontab"), strings.Contains(c, "/etc/cron.d/"):
		return DeSistema, true
	case strings.Contains(c, "/var/spool/cron/"):
		return DeUsuario, true
	}
	return 0, false
}

// Linha é um agendamento interpretado.
type Linha struct {
	Usuario string // só no formato DeSistema
	Comando string
}

var reVariavel = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\s*=`)

// Interpretar separa o agendamento do comando. Devolve falso para linha
// vazia, comentário, definição de variável ou linha incompleta.
func Interpretar(linha string, f Formato) (Linha, bool) {
	l := strings.TrimSpace(linha)
	if l == "" || strings.HasPrefix(l, "#") || reVariavel.MatchString(l) {
		return Linha{}, false
	}
	campos := 5
	switch {
	case f == Anacron:
		campos = 3
	case strings.HasPrefix(l, "@"):
		campos = 1
	}
	if f == DeSistema {
		campos++
	}
	resto := l
	var lidos []string
	for i := 0; i < campos; i++ {
		resto = strings.TrimLeft(resto, " \t")
		fim := strings.IndexAny(resto, " \t")
		if fim < 0 {
			return Linha{}, false
		}
		lidos = append(lidos, resto[:fim])
		resto = resto[fim:]
	}
	r := Linha{Comando: strings.TrimSpace(resto)}
	if f == DeSistema {
		r.Usuario = lidos[len(lidos)-1]
	}
	// No crontab, "%" sem barra invertida encerra o comando: o que vem depois
	// é entregue a ele pela entrada padrão.
	if f != Anacron {
		for i := 0; i < len(r.Comando); i++ {
			if r.Comando[i] == '%' && (i == 0 || r.Comando[i-1] != '\\') {
				r.Comando = strings.TrimSpace(r.Comando[:i])
				break
			}
		}
	}
	return r, r.Comando != ""
}

// repassam são os utilitários que executam o comando que recebem.
var repassam = map[string]bool{
	"sudo": true, "doas": true, "nice": true, "ionice": true, "nohup": true, "exec": true,
	"env": true, "timeout": true, "setsid": true, "time": true, "command": true,
	"chronic": true, "flock": true, "chrt": true, "taskset": true, "stdbuf": true, "runuser": true, "su": true,
}

var reInterpretador = regexp.MustCompile(`^(\.|source|(ba|da|z|k|a)?sh|python[0-9.]*|perl|ruby|php[0-9.]*|node|nodejs|lua[0-9.]*)$`)

var reSeparador = regexp.MustCompile(`\|\||&&|[;|&\n]`)

// Alvos devolve os arquivos que o comando executa, na ordem em que aparecem
// e sem repetição. Só entram caminhos absolutos ou iniciados por "~/" ou
// "$HOME/": um nome solto ("logrotate") depende do PATH e fica de fora.
func Alvos(comando string) []string {
	var alvos []string
	visto := map[string]bool{}
	for _, trecho := range reSeparador.Split(comando, -1) {
		if a := alvoDoTrecho(trecho); a != "" && !visto[a] {
			visto[a] = true
			alvos = append(alvos, a)
		}
	}
	return alvos
}

func alvoDoTrecho(trecho string) string {
	// As aspas são descartadas: em `bash -c "/tmp/x.sh a"` interessa o caminho.
	limpo := strings.NewReplacer(`"`, " ", `'`, " ", "`", " ", "$(", " ", "(", " ", ")", " ", "{", " ", "}", " ").Replace(trecho)
	var palavras []string
	for _, p := range strings.Fields(limpo) {
		if reVariavel.MatchString(p) {
			continue
		}
		palavras = append(palavras, p)
	}
	if len(palavras) == 0 {
		return ""
	}
	primeira := palavras[0]
	nome := path.Base(primeira)
	if !repassam[nome] && !reInterpretador.MatchString(nome) {
		if caminho(primeira) {
			return primeira
		}
		return ""
	}
	// Utilitário de repasse ou interpretador: o alvo é o primeiro caminho que
	// vier depois, pulando o arquivo de trava do flock e os redirecionamentos.
	pular := nome == "flock" // o primeiro caminho depois do flock é o arquivo de trava
	destino := false         // a palavra anterior foi um redirecionamento solto (">")
	for _, p := range palavras[1:] {
		if destino {
			destino = false
			continue
		}
		if strings.ContainsAny(p, "<>") {
			destino = strings.HasSuffix(p, ">") || strings.HasSuffix(p, "<")
			continue
		}
		if !caminho(p) {
			continue
		}
		if b := path.Base(p); repassam[b] || reInterpretador.MatchString(b) {
			pular = pular || b == "flock"
			continue
		}
		if pular {
			pular = false
			continue
		}
		return p
	}
	if caminho(primeira) {
		return primeira
	}
	return ""
}

func caminho(p string) bool {
	return strings.HasPrefix(p, "/") && len(p) > 1 || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "$HOME/") || strings.HasPrefix(p, "${HOME}/")
}

// EmPastaTemporaria informa se o caminho fica numa pasta em que qualquer
// usuário grava.
func EmPastaTemporaria(p string) bool {
	for _, t := range []string{"/tmp/", "/var/tmp/", "/dev/shm/"} {
		if strings.HasPrefix(p, t) {
			return true
		}
	}
	return false
}
