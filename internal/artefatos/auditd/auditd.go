// Package auditd interpreta o log do subsistema de auditoria do Linux
// (/var/log/audit/audit.log): registros "type=... msg=audit(segundos.ms:serial): campo=valor ...".
// Os registros de um mesmo evento (SYSCALL, EXECVE, CWD, PATH, PROCTITLE)
// compartilham o serial e são agrupados em Evento.
package auditd

import (
	"bufio"
	"encoding/hex"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Registro é uma linha do log.
type Registro struct {
	Tipo    string            `json:"tipo"`
	Horario time.Time         `json:"horario_utc"`
	Serial  uint64            `json:"serial"`
	Campos  map[string]string `json:"campos"`
}

// Evento reúne os registros de mesmo horário e serial.
type Evento struct {
	Horario   time.Time  `json:"horario_utc"`
	Serial    uint64     `json:"serial"`
	Registros []Registro `json:"registros"`
}

const (
	maxLinha     = 1 << 20
	maxPendentes = 4096 // eventos abertos ao mesmo tempo antes de descarregar o mais antigo
	maxRegistros = 512  // registros guardados por evento
)

// interpretar lê uma linha; ok é falso se ela não for um registro de auditoria.
func interpretar(linha string) (Registro, bool) {
	var r Registro
	i := strings.Index(linha, "type=")
	if i < 0 {
		return r, false
	}
	linha = linha[i+5:]
	j := strings.IndexByte(linha, ' ')
	if j <= 0 {
		return r, false
	}
	r.Tipo = linha[:j]
	resto := linha[j+1:]
	k := strings.Index(resto, "msg=audit(")
	if k < 0 {
		return r, false
	}
	resto = resto[k+10:]
	f := strings.Index(resto, "):")
	if f < 0 {
		return r, false
	}
	carimbo := resto[:f]
	resto = resto[f+2:]
	dp := strings.IndexByte(carimbo, ':')
	if dp < 0 {
		return r, false
	}
	seg, err1 := strconv.ParseFloat(carimbo[:dp], 64)
	serial, err2 := strconv.ParseUint(carimbo[dp+1:], 10, 64)
	if err1 != nil || err2 != nil || seg < 0 || seg > 1e11 {
		return r, false
	}
	// segundos.milissegundos, sem passar por ponto flutuante na parte fracionária
	s, ms := carimbo[:dp], "0"
	if p := strings.IndexByte(s, '.'); p >= 0 {
		s, ms = s[:p], s[p+1:]
	}
	si, _ := strconv.ParseInt(s, 10, 64)
	mi, _ := strconv.ParseInt((ms + "000")[:3], 10, 64)
	r.Horario, r.Serial = time.Unix(si, mi*int64(time.Millisecond)).UTC(), serial
	r.Campos = campos(resto)
	return r, true
}

// campos separa "a=1 b="x y" msg='c=2 d=3'" em pares. O conteúdo de msg='...'
// (registros gerados por programas, como USER_LOGIN) é aberto no mesmo mapa.
func campos(s string) map[string]string {
	m := map[string]string{}
	for len(s) > 0 && len(m) < 256 {
		s = strings.TrimLeft(s, " \x1d")
		ig := strings.IndexByte(s, '=')
		if ig <= 0 {
			break
		}
		if esp := strings.IndexAny(s[:ig], " \x1d"); esp >= 0 {
			s = s[esp+1:] // palavra solta, sem valor
			continue
		}
		chave := s[:ig]
		s = s[ig+1:]
		var valor string
		switch {
		case strings.HasPrefix(s, `"`):
			f := strings.IndexByte(s[1:], '"')
			if f < 0 {
				valor, s = s[1:], ""
			} else {
				valor, s = s[1:1+f], s[f+2:]
			}
		case strings.HasPrefix(s, "'"):
			f := strings.IndexByte(s[1:], '\'')
			interno := s[1:]
			if f >= 0 {
				interno, s = s[1:1+f], s[f+2:]
			} else {
				s = ""
			}
			if chave == "msg" {
				for k, v := range campos(interno) {
					if _, ja := m[k]; !ja {
						m[k] = v
					}
				}
				continue
			}
			valor = interno
		default:
			f := strings.IndexAny(s, " \x1d")
			if f < 0 {
				valor, s = s, ""
			} else {
				valor, s = s[:f], s[f+1:]
			}
			if textual(chave) {
				valor = decodificar(valor)
			}
		}
		if _, ja := m[chave]; !ja {
			m[chave] = valor
		}
	}
	return m
}

// textual diz se o campo é dos que o kernel grava em hexadecimal quando o
// valor tem espaço, aspas ou caractere de controle.
func textual(chave string) bool {
	switch chave {
	case "proctitle", "comm", "exe", "name", "cwd", "cmd", "acct", "data", "key", "path", "dir", "new", "old", "watch", "sw", "grp":
		return true
	}
	if len(chave) >= 2 && chave[0] == 'a' {
		_, err := strconv.Atoi(strings.SplitN(chave[1:], "[", 2)[0])
		return err == nil
	}
	return false
}

func decodificar(v string) string {
	if len(v) < 2 || len(v)%2 != 0 || v == "(null)" {
		return v
	}
	b, err := hex.DecodeString(v)
	if err != nil {
		return v
	}
	// Os argumentos do proctitle são separados por NUL.
	s := strings.TrimRight(strings.ReplaceAll(string(b), "\x00", " "), " ")
	if !utf8.ValidString(s) {
		return v
	}
	for _, r := range s {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return v
		}
	}
	return s
}

// Ler percorre o log e chama fn para cada evento, na ordem em que cada evento
// começa. Linhas que não são registros de auditoria são contadas em ignoradas.
func Ler(r io.Reader, fn func(Evento) error) (eventos, ignoradas int, err error) {
	type chave struct {
		ms     int64
		serial uint64
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), maxLinha)
	abertos := map[chave]*Evento{}
	var fila []chave
	solta := func(ate int) error {
		for len(fila) > ate {
			k := fila[0]
			fila = fila[1:]
			ev := abertos[k]
			delete(abertos, k)
			eventos++
			if err := fn(*ev); err != nil {
				return err
			}
		}
		return nil
	}
	for sc.Scan() {
		reg, ok := interpretar(sc.Text())
		if !ok {
			if strings.TrimSpace(sc.Text()) != "" {
				ignoradas++
			}
			continue
		}
		k := chave{reg.Horario.UnixMilli(), reg.Serial}
		ev := abertos[k]
		if ev == nil {
			ev = &Evento{Horario: reg.Horario, Serial: reg.Serial}
			abertos[k] = ev
			fila = append(fila, k)
		}
		if len(ev.Registros) < maxRegistros {
			ev.Registros = append(ev.Registros, reg)
		}
		if err := solta(maxPendentes); err != nil {
			return eventos, ignoradas, err
		}
	}
	if err := solta(0); err != nil {
		return eventos, ignoradas, err
	}
	if sc.Err() == bufio.ErrTooLong {
		return eventos, ignoradas, nil // linha gigante: para no que já foi lido
	}
	return eventos, ignoradas, sc.Err()
}

// Campo devolve o valor do campo no primeiro registro do tipo dado ("" serve
// para qualquer tipo).
func (e Evento) Campo(tipo, nome string) string {
	for _, r := range e.Registros {
		if tipo == "" || r.Tipo == tipo {
			if v, ok := r.Campos[nome]; ok {
				return v
			}
		}
	}
	return ""
}

// Tipos lista os tipos de registro do evento, sem repetição.
func (e Evento) Tipos() []string {
	var out []string
	visto := map[string]bool{}
	for _, r := range e.Registros {
		if !visto[r.Tipo] {
			visto[r.Tipo] = true
			out = append(out, r.Tipo)
		}
	}
	return out
}

// LinhaDeComando reconstrói o comando de um evento de execução: os
// argumentos do registro EXECVE (a0, a1, ...) ou, na falta dele, o PROCTITLE.
func (e Evento) LinhaDeComando() string {
	for _, r := range e.Registros {
		if r.Tipo != "EXECVE" {
			continue
		}
		type arg struct {
			n int
			v string
		}
		var args []arg
		for k, v := range r.Campos {
			if len(k) < 2 || k[0] != 'a' {
				continue
			}
			// argumentos longos vêm partidos em a2[0], a2[1]...
			nome := strings.SplitN(k[1:], "[", 2)
			n, err := strconv.Atoi(nome[0])
			if err != nil || strings.HasSuffix(k, "_len") {
				continue
			}
			parte := 0
			if len(nome) == 2 {
				parte, _ = strconv.Atoi(strings.TrimSuffix(nome[1], "]"))
			}
			args = append(args, arg{n*10000 + parte, v})
		}
		sort.Slice(args, func(i, j int) bool { return args[i].n < args[j].n })
		var b strings.Builder
		for i, a := range args {
			if i > 0 && a.n%10000 == 0 {
				b.WriteByte(' ')
			}
			b.WriteString(a.v)
		}
		if b.Len() > 0 {
			return b.String()
		}
	}
	return e.Campo("PROCTITLE", "proctitle")
}
