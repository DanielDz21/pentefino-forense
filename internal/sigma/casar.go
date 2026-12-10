package sigma

import (
	"encoding/base64"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"

	"gopkg.in/yaml.v3"
)

// Registro é um evento pronto para avaliação: canal, EventID e campos
// (EventData/UserData mais Channel, EventID, Provider_Name, Computer...).
type Registro struct {
	Canal   string
	EventID int
	Campos  map[string]string

	canalMin string
	baixo    map[string]string
	todos    []string
}

func (ev *Registro) campo(nome string) (orig, min string, ok bool) {
	orig, ok = ev.Campos[nome]
	if !ok {
		return "", "", false
	}
	if ev.baixo == nil {
		ev.baixo = make(map[string]string, len(ev.Campos))
	}
	m, ok2 := ev.baixo[nome]
	if !ok2 {
		m = strings.ToLower(orig)
		ev.baixo[nome] = m
	}
	return orig, m, true
}

func (ev *Registro) valores() []string {
	if ev.todos == nil {
		for k := range ev.Campos {
			_, m, _ := ev.campo(k)
			ev.todos = append(ev.todos, m)
		}
	}
	return ev.todos
}

// selecao é OU de alternativas; cada alternativa é E de condições de campo.
type selecao struct {
	alternativas [][]condCampo
	palavras     []casador // busca em qualquer campo (OU)
}

type condCampo struct {
	campo   string
	todos   bool        // modificador all: todos os valores precisam casar
	valores [][]casador // por valor original, alternativas (windash, base64offset)
}

func (s *selecao) casa(ev *Registro) bool {
	if len(s.palavras) > 0 {
		for _, p := range s.palavras {
			for _, v := range ev.valores() {
				if p.casa(v, v, true, ev) {
					return true
				}
			}
		}
		return false
	}
	for _, alt := range s.alternativas {
		ok := true
		for i := range alt {
			if !alt[i].casa(ev) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func (c *condCampo) casa(ev *Registro) bool {
	orig, min, presente := ev.campo(c.campo)
	casaValor := func(alts []casador) bool {
		for _, m := range alts {
			if m.casa(orig, min, presente, ev) {
				return true
			}
		}
		return false
	}
	if c.todos {
		for _, v := range c.valores {
			if !casaValor(v) {
				return false
			}
		}
		return len(c.valores) > 0
	}
	for _, v := range c.valores {
		if casaValor(v) {
			return true
		}
	}
	return false
}

// casador testa um valor de campo (orig, em minúsculas, se existe).
type casador interface {
	casa(orig, min string, presente bool, ev *Registro) bool
}

type casaNulo struct{}

func (casaNulo) casa(orig, _ string, presente bool, _ *Registro) bool { return !presente || orig == "" }

type casaExiste bool

func (c casaExiste) casa(_, _ string, presente bool, _ *Registro) bool { return presente == bool(c) }

type casaTexto struct {
	tipo byte // '=', '^' prefixo, '$' sufixo, '~' contém, 'r' regex
	s    string
	re   *regexp.Regexp
}

func (c *casaTexto) casa(_, min string, presente bool, _ *Registro) bool {
	if !presente {
		return false
	}
	switch c.tipo {
	case '=':
		return min == c.s
	case '^':
		return strings.HasPrefix(min, c.s)
	case '$':
		return strings.HasSuffix(min, c.s)
	case '~':
		return strings.Contains(min, c.s)
	}
	return c.re.MatchString(min)
}

type casaRegex struct{ re *regexp.Regexp }

func (c casaRegex) casa(orig, _ string, presente bool, _ *Registro) bool {
	return presente && c.re.MatchString(orig)
}

type casaCIDR struct{ rede *net.IPNet }

func (c casaCIDR) casa(orig, _ string, presente bool, _ *Registro) bool {
	if !presente {
		return false
	}
	ip := net.ParseIP(strings.Trim(orig, "[]"))
	return ip != nil && c.rede.Contains(ip)
}

type casaNum struct {
	op string
	n  float64
}

func (c casaNum) casa(orig, _ string, presente bool, _ *Registro) bool {
	if !presente {
		return false
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(orig), 64)
	if err != nil {
		return false
	}
	switch c.op {
	case "lt":
		return v < c.n
	case "lte":
		return v <= c.n
	case "gt":
		return v > c.n
	}
	return v >= c.n
}

type casaRef struct {
	campo string
	tipo  byte
}

func (c casaRef) casa(_, min string, presente bool, ev *Registro) bool {
	_, outro, ok := ev.campo(c.campo)
	if !presente || !ok {
		return false
	}
	switch c.tipo {
	case '^':
		return strings.HasPrefix(min, outro)
	case '$':
		return strings.HasSuffix(min, outro)
	case '~':
		return strings.Contains(min, outro)
	}
	return min == outro
}

// ---- compilação ----

func compilarSelecao(n *yaml.Node) (*selecao, error) {
	s := &selecao{}
	switch n.Kind {
	case yaml.MappingNode:
		alt, err := compilarMapa(n)
		if err != nil {
			return nil, err
		}
		s.alternativas = [][]condCampo{alt}
	case yaml.SequenceNode:
		for _, item := range n.Content {
			switch item.Kind {
			case yaml.MappingNode:
				alt, err := compilarMapa(item)
				if err != nil {
					return nil, err
				}
				s.alternativas = append(s.alternativas, alt)
			case yaml.ScalarNode:
				ms, err := compilarValor(item, mods{contem: true})
				if err != nil {
					return nil, err
				}
				s.palavras = append(s.palavras, ms...)
			default:
				return nil, fmt.Errorf("item de lista inesperado")
			}
		}
		if len(s.palavras) > 0 && len(s.alternativas) > 0 {
			return nil, fmt.Errorf("lista mista: %w", ErrNaoSuportada)
		}
	default:
		return nil, fmt.Errorf("seleção deve ser mapa ou lista")
	}
	return s, nil
}

type mods struct {
	contem, inicio, fim, todos, windash, b64, b64off, existe, ref bool
	re                                                            string // flags (i, m, s) ou "-" se re sem flags
	cidr                                                          bool
	num                                                           string
	utf16                                                         bool
}

func compilarMapa(n *yaml.Node) ([]condCampo, error) {
	var out []condCampo
	for i := 0; i+1 < len(n.Content); i += 2 {
		chave, val := n.Content[i].Value, n.Content[i+1]
		partes := strings.Split(chave, "|")
		c := condCampo{campo: partes[0]}
		var m mods
		for _, mod := range partes[1:] {
			switch strings.ToLower(mod) {
			case "contains":
				m.contem = true
			case "startswith":
				m.inicio = true
			case "endswith":
				m.fim = true
			case "all":
				m.todos = true
			case "windash":
				m.windash = true
			case "base64":
				m.b64 = true
			case "base64offset":
				m.b64off = true
			case "wide", "utf16le", "utf16":
				m.utf16 = true
			case "exists":
				m.existe = true
			case "fieldref":
				m.ref = true
			case "cidr":
				m.cidr = true
			case "re":
				if m.re == "" {
					m.re = "-"
				}
			case "i", "ignorecase":
				m.re += "i"
			case "m", "multiline":
				m.re += "m"
			case "s", "dotall":
				m.re += "s"
			case "lt", "lte", "gt", "gte":
				m.num = strings.ToLower(mod)
			default:
				return nil, fmt.Errorf("modificador %q: %w", mod, ErrNaoSuportada)
			}
		}
		if c.campo == "" {
			return nil, fmt.Errorf("campo vazio (palavra-chave com modificador): %w", ErrNaoSuportada)
		}
		c.todos = m.todos
		var itens []*yaml.Node
		if val.Kind == yaml.SequenceNode {
			itens = val.Content
		} else {
			itens = []*yaml.Node{val}
		}
		for _, it := range itens {
			ms, err := compilarValor(it, m)
			if err != nil {
				return nil, err
			}
			c.valores = append(c.valores, ms)
		}
		if len(itens) == 0 { // lista vazia: nunca casa
			c.valores = nil
		}
		out = append(out, c)
	}
	return out, nil
}

func compilarValor(n *yaml.Node, m mods) ([]casador, error) {
	if n.Kind != yaml.ScalarNode {
		return nil, fmt.Errorf("valor composto: %w", ErrNaoSuportada)
	}
	if n.Tag == "!!null" {
		return []casador{casaNulo{}}, nil
	}
	v := n.Value
	switch {
	case m.existe:
		return []casador{casaExiste(strings.EqualFold(v, "true"))}, nil
	case m.num != "":
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return nil, fmt.Errorf("valor numérico %q", v)
		}
		return []casador{casaNum{m.num, f}}, nil
	case m.cidr:
		_, rede, err := net.ParseCIDR(v)
		if err != nil {
			return nil, fmt.Errorf("cidr %q", v)
		}
		return []casador{casaCIDR{rede}}, nil
	case m.ref:
		t := byte('=')
		switch {
		case m.contem:
			t = '~'
		case m.inicio:
			t = '^'
		case m.fim:
			t = '$'
		}
		return []casador{casaRef{v, t}}, nil
	case m.re != "":
		flags := strings.TrimPrefix(m.re, "-")
		expr := v
		if flags != "" {
			expr = "(?" + flags + ")" + v
		}
		re, err := regexp.Compile(expr)
		if err != nil { // RE2 não tem lookaround e retrorreferências
			return nil, fmt.Errorf("regex %q: %w", v, ErrNaoSuportada)
		}
		return []casador{casaRegex{re}}, nil
	}
	if m.utf16 && !(m.b64 || m.b64off) {
		return nil, fmt.Errorf("wide sem base64: %w", ErrNaoSuportada)
	}
	partes := analisarCuringas(v)
	var variantes [][]peca
	switch {
	case m.b64 || m.b64off:
		if temCuringa(partes) {
			return nil, fmt.Errorf("base64 com curinga: %w", ErrNaoSuportada)
		}
		lit := []byte(literal(partes))
		if m.utf16 {
			lit = paraUTF16(literal(partes))
		}
		if m.b64 {
			variantes = [][]peca{{{texto: base64.StdEncoding.EncodeToString(lit)}}}
		} else {
			for _, s := range base64Deslocado(lit) {
				variantes = append(variantes, []peca{{texto: s}})
			}
		}
	case m.windash:
		for _, vv := range expandirWindash(partes) {
			variantes = append(variantes, vv)
		}
	default:
		variantes = [][]peca{partes}
	}
	var out []casador
	for _, p := range variantes {
		if m.contem || m.fim {
			p = append([]peca{{curinga: '*'}}, p...)
		}
		if m.contem || m.inicio {
			p = append(p, peca{curinga: '*'})
		}
		// base64 é sensível a maiúsculas: compara no original via regex exata
		c, err := compilarPadrao(p, m.b64 || m.b64off)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// peca é um pedaço literal ou um curinga (* ou ?).
type peca struct {
	texto   string
	curinga byte
}

func analisarCuringas(s string) []peca {
	var out []peca
	var sb strings.Builder
	flush := func() {
		if sb.Len() > 0 {
			out = append(out, peca{texto: sb.String()})
			sb.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s) && (s[i+1] == '*' || s[i+1] == '?' || s[i+1] == '\\'):
			sb.WriteByte(s[i+1])
			i++
		case c == '*' || c == '?':
			flush()
			out = append(out, peca{curinga: c})
		default:
			sb.WriteByte(c)
		}
	}
	flush()
	return out
}

func temCuringa(p []peca) bool {
	for _, x := range p {
		if x.curinga != 0 {
			return true
		}
	}
	return false
}

func literal(p []peca) string {
	var sb strings.Builder
	for _, x := range p {
		sb.WriteString(x.texto)
	}
	return sb.String()
}

func compilarPadrao(p []peca, sensivel bool) (casador, error) {
	// junta curingas * consecutivos
	var q []peca
	for _, x := range p {
		if x.curinga == '*' && len(q) > 0 && q[len(q)-1].curinga == '*' {
			continue
		}
		q = append(q, x)
	}
	low := func(s string) string {
		if sensivel {
			return s
		}
		return strings.ToLower(s)
	}
	if !sensivel {
		switch {
		case len(q) == 0:
			return &casaTexto{tipo: '=', s: ""}, nil
		case len(q) == 1 && q[0].curinga == 0:
			return &casaTexto{tipo: '=', s: low(q[0].texto)}, nil
		case len(q) == 1 && q[0].curinga == '*':
			return &casaTexto{tipo: '^', s: ""}, nil
		case len(q) == 2 && q[0].curinga == 0 && q[1].curinga == '*':
			return &casaTexto{tipo: '^', s: low(q[0].texto)}, nil
		case len(q) == 2 && q[0].curinga == '*' && q[1].curinga == 0:
			return &casaTexto{tipo: '$', s: low(q[1].texto)}, nil
		case len(q) == 3 && q[0].curinga == '*' && q[1].curinga == 0 && q[2].curinga == '*':
			return &casaTexto{tipo: '~', s: low(q[1].texto)}, nil
		}
	}
	var sb strings.Builder
	sb.WriteString("(?s)^")
	for _, x := range q {
		switch x.curinga {
		case '*':
			sb.WriteString(".*")
		case '?':
			sb.WriteString(".")
		default:
			sb.WriteString(regexp.QuoteMeta(low(x.texto)))
		}
	}
	sb.WriteString("$")
	re, err := regexp.Compile(sb.String())
	if err != nil {
		return nil, err
	}
	if sensivel {
		return casaRegex{re}, nil
	}
	return &casaTexto{tipo: 'r', re: re}, nil
}

var reWindash = regexp.MustCompile(`\B[-/]\b`)

// expandirWindash gera as variantes com -, /, – (en dash), — (em dash) e ―.
func expandirWindash(p []peca) [][]peca {
	var out [][]peca
	for _, d := range []string{"-", "/", "–", "—", "―"} {
		var v []peca
		for _, x := range p {
			if x.curinga == 0 {
				x.texto = reWindash.ReplaceAllString(x.texto, d)
			}
			v = append(v, x)
		}
		out = append(out, v)
	}
	return out
}

// base64Deslocado devolve as três codificações possíveis do texto conforme
// o deslocamento dentro do fluxo base64 (como no pySigma).
func base64Deslocado(b []byte) []string {
	inicio := []int{0, 2, 3}
	fim := []int{0, 3, 2}
	var out []string
	for i := 0; i < 3; i++ {
		enc := base64.StdEncoding.EncodeToString(append(make([]byte, i), b...))
		corte := fim[(len(b)+i)%3]
		if inicio[i] > len(enc)-corte {
			continue
		}
		out = append(out, enc[inicio[i]:len(enc)-corte])
	}
	return out
}

func paraUTF16(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, x := range u {
		b[2*i] = byte(x)
		b[2*i+1] = byte(x >> 8)
	}
	return b
}
