// Package remoto dispara a coleta em várias máquinas a partir da estação da
// equipe: leva o binário, executa, traz o pacote e apaga o que levou.
package remoto

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// Alvo é uma máquina onde coletar.
type Alvo struct {
	Transporte string // "ssh" ou "winrm"
	Usuario    string
	Host       string
	Porta      int
}

// Endereco devolve host:porta.
func (a Alvo) Endereco() string { return net.JoinHostPort(a.Host, strconv.Itoa(a.Porta)) }

func (a Alvo) String() string {
	return fmt.Sprintf("%s://%s@%s", a.Transporte, a.Usuario, a.Endereco())
}

// Rotulo identifica a máquina em mensagens e na pasta local: o nome, com a
// porta quando ela não é a padrão do transporte.
func (a Alvo) Rotulo() string {
	if a.Porta == portaPadrao[a.Transporte] {
		return a.Host
	}
	return a.Endereco()
}

var portaPadrao = map[string]int{"ssh": 22, "winrm": 5986}

// InterpretarAlvo lê "[ssh://|winrm://][usuario@]host[:porta]".
func InterpretarAlvo(s, usuarioPadrao string) (Alvo, error) {
	a := Alvo{Transporte: "ssh", Usuario: usuarioPadrao}
	orig := s
	if i := strings.Index(s, "://"); i >= 0 {
		a.Transporte, s = strings.ToLower(s[:i]), s[i+3:]
	}
	if a.Transporte != "ssh" && a.Transporte != "winrm" {
		return a, fmt.Errorf("%q: transporte desconhecido (use ssh:// ou winrm://)", orig)
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		a.Usuario, s = s[:i], s[i+1:]
	}
	s = strings.TrimSuffix(s, "/")
	host, porta := s, ""
	if h, p, err := net.SplitHostPort(s); err == nil {
		host, porta = h, p
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		host = s[1 : len(s)-1]
	}
	a.Host = host
	a.Porta = portaPadrao[a.Transporte]
	if porta != "" {
		n, err := strconv.Atoi(porta)
		if err != nil || n < 1 || n > 65535 {
			return a, fmt.Errorf("%q: porta inválida", orig)
		}
		a.Porta = n
	}
	if a.Host == "" || strings.ContainsAny(a.Host, " /\\'\"") {
		return a, fmt.Errorf("%q: nome de máquina inválido", orig)
	}
	if a.Usuario == "" {
		return a, fmt.Errorf("%q: informe o usuário (usuario@maquina ou -usuario)", orig)
	}
	return a, nil
}

// LerAlvos junta as máquinas dadas na linha de comando com as de um arquivo
// (uma por linha; "#" começa comentário), sem repetir.
func LerAlvos(arquivo string, extras []string, usuarioPadrao string) ([]Alvo, error) {
	var linhas []string
	if arquivo != "" {
		f, err := os.Open(arquivo)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			l := sc.Text()
			if i := strings.Index(l, "#"); i >= 0 {
				l = l[:i]
			}
			if l = strings.TrimSpace(l); l != "" {
				linhas = append(linhas, l)
			}
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	linhas = append(linhas, extras...)
	var out []Alvo
	visto := map[string]bool{}
	for _, l := range linhas {
		a, err := InterpretarAlvo(l, usuarioPadrao)
		if err != nil {
			return nil, err
		}
		if !visto[a.String()] {
			visto[a.String()] = true
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("nenhuma máquina informada")
	}
	return out, nil
}
