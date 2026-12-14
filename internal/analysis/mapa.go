package analysis

import (
	"fmt"
	"html"
	"html/template"
	"sort"
	"strings"
	"time"
)

// Mapa do incidente: cruza os acessos de todas as coletas para mostrar de
// qual máquina se chegou a qual, com que conta e em que ordem. É hipótese de
// trabalho: uma seta diz que houve logon vindo daquele endereço, não que o
// invasor passou por ali.

const (
	maxExternosNoMapa   = 12        // origens não coletadas desenhadas uma a uma
	maxNosNoDesenho     = 40        // acima disso, só as tabelas
	maxLinhaFrota       = 1500      // eventos na linha do tempo única
	janelaContaEmVarias = time.Hour // mesma conta em várias máquinas dentro deste tempo
	minMaquinasPorConta = 3
	idSoFalhas          = "(só falhas)"
	idOutros            = "(outros)"
)

// NoMapa é uma máquina coletada ou um endereço de onde vieram acessos.
type NoMapa struct {
	ID        string    `json:"id"`
	Rotulo    string    `json:"rotulo"`
	Coletada  bool      `json:"coletada"`
	Interno   bool      `json:"endereco_interno,omitempty"` // não coletada, mas da rede interna
	Enderecos []string  `json:"enderecos,omitempty"`
	Risco     int       `json:"risco,omitempty"`
	Faixa     string    `json:"faixa,omitempty"`
	Primeiro  time.Time `json:"primeiro_acesso_utc"`
	Agrupados int       `json:"enderecos_agrupados,omitempty"`
	nivel     int
}

// ArestaMapa reúne os acessos de uma origem a um destino.
type ArestaMapa struct {
	De         string    `json:"de"`
	Para       string    `json:"para"`
	Contas     []string  `json:"contas"`
	Protocolos []string  `json:"protocolos"`
	Sucessos   int       `json:"sucessos"`
	Falhas     int       `json:"falhas"`
	Primeiro   time.Time `json:"primeiro_utc"`
	Ultimo     time.Time `json:"ultimo_utc"`
}

// EventoFrota é uma linha da linha do tempo única.
type EventoFrota struct {
	Horario    time.Time  `json:"horario_utc"`
	Maquina    string     `json:"maquina"`
	Tipo       string     `json:"tipo"` // "acesso" ou "achado"
	Severidade Severidade `json:"severidade,omitempty"`
	Descricao  string     `json:"descricao"`
}

// ContaEmVarias é uma conta que entrou em várias máquinas em pouco tempo.
type ContaEmVarias struct {
	Conta    string    `json:"conta"`
	Maquinas []string  `json:"maquinas"`
	Origens  []string  `json:"origens"`
	Inicio   time.Time `json:"inicio_utc"`
	Fim      time.Time `json:"fim_utc"`
}

// Mapa é o resultado do cruzamento dos acessos.
type Mapa struct {
	Nos         []NoMapa        `json:"nos"`
	Arestas     []ArestaMapa    `json:"arestas"`
	Contas      []ContaEmVarias `json:"contas_em_varias_maquinas,omitempty"`
	Linha       []EventoFrota   `json:"linha_do_tempo,omitempty"`
	LinhaOmitiu int             `json:"eventos_antigos_omitidos,omitempty"`
	ParaColetar []string        `json:"maquinas_internas_nao_coletadas,omitempty"`
}

// maquinaDoMapa é o que o mapa precisa de cada coleta.
type maquinaDoMapa struct {
	rotulo string
	res    *Resultado
}

func semDominio(conta string) string {
	if i := strings.LastIndexByte(conta, '\\'); i >= 0 {
		conta = conta[i+1:]
	}
	if i := strings.IndexByte(conta, '@'); i > 0 {
		conta = conta[:i]
	}
	return strings.ToLower(conta)
}

func nomeCurto(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if i := strings.IndexByte(h, '.'); i > 0 && strings.ContainsAny(h, "abcdefghijklmnopqrstuvwxyz") {
		return h[:i]
	}
	return h
}

func acrescentar(lista []string, s string, limite int) []string {
	for _, x := range lista {
		if strings.EqualFold(x, s) {
			return lista
		}
	}
	if len(lista) < limite {
		lista = append(lista, s)
	}
	return lista
}

// montarMapa cruza os acessos das máquinas. Devolve nil se não houver acesso
// entre endereços diferentes.
func montarMapa(ms []maquinaDoMapa) *Mapa {
	quem := map[string]string{} // nome ou endereço -> rótulo da máquina coletada
	nos := map[string]*NoMapa{}
	for _, m := range ms {
		n := &NoMapa{ID: m.rotulo, Rotulo: m.rotulo, Coletada: true, Risco: m.res.Risco.Pontuacao, Faixa: m.res.Risco.Faixa, Enderecos: enderecosDoHost(m.res.Host)}
		nos[n.ID] = n
		for _, k := range append([]string{strings.ToLower(m.res.Coleta.Hostname), nomeCurto(m.res.Coleta.Hostname)}, n.Enderecos...) {
			if _, tem := quem[k]; !tem && k != "" {
				quem[k] = m.rotulo
			}
		}
	}
	resolver := func(pontas ...string) (string, bool) {
		for _, p := range pontas {
			if p == "" {
				continue
			}
			if r, ok := quem[strings.ToLower(p)]; ok {
				return r, true
			}
			if r, ok := quem[nomeCurto(p)]; ok {
				return r, true
			}
		}
		return "", false
	}
	type par struct{ de, para string }
	arestas := map[par]*ArestaMapa{}
	ligar := func(de, para string, a Acesso) {
		k := par{de, para}
		e := arestas[k]
		if e == nil {
			e = &ArestaMapa{De: de, Para: para, Primeiro: a.Horario}
			arestas[k] = e
		}
		if a.Sucesso {
			e.Sucessos++
		} else {
			e.Falhas++
		}
		e.Contas = acrescentar(e.Contas, a.Conta, 6)
		e.Protocolos = acrescentar(e.Protocolos, a.Protocolo, 4)
		if a.Horario.Before(e.Primeiro) {
			e.Primeiro = a.Horario
		}
		if a.Horario.After(e.Ultimo) {
			e.Ultimo = a.Horario
		}
	}
	mapa := &Mapa{}
	type logon struct {
		quando          time.Time
		maquina, origem string
	}
	porConta := map[string][]logon{}
	for _, m := range ms {
		for _, a := range m.res.Acessos {
			outro, coletada := resolver(a.Outro, a.Estacao)
			if coletada && outro == m.rotulo {
				continue
			}
			if !coletada {
				outro = a.Outro
				if nos[outro] == nil {
					nos[outro] = &NoMapa{ID: outro, Rotulo: outro, Interno: enderecoInterno(outro)}
				}
				if a.Estacao != "" {
					nos[outro].Enderecos = acrescentar(nos[outro].Enderecos, a.Estacao, 3)
				}
			}
			if a.Sentido == "saída" {
				ligar(m.rotulo, outro, a)
				continue
			}
			ligar(outro, m.rotulo, a)
			if a.Sucesso {
				porConta[semDominio(a.Conta)] = append(porConta[semDominio(a.Conta)], logon{a.Horario, m.rotulo, outro})
				mapa.Linha = append(mapa.Linha, EventoFrota{Horario: a.Horario, Maquina: m.rotulo, Tipo: "acesso",
					Descricao: fmt.Sprintf("%s entrou vindo de %s (%s)", a.Conta, outro, a.Protocolo)})
			}
		}
		for _, a := range m.res.Achados {
			if a.Severidade >= Media && a.Horario != nil {
				mapa.Linha = append(mapa.Linha, EventoFrota{Horario: *a.Horario, Maquina: m.rotulo, Tipo: "achado", Severidade: a.Severidade, Descricao: a.Titulo})
			}
		}
	}
	if len(arestas) == 0 {
		return nil
	}

	// Origens não coletadas que só erraram a senha viram um nó só; das que
	// entraram, as mais antigas ficam e o resto é agrupado.
	entrou := map[string]bool{}
	for _, e := range arestas {
		if e.Sucessos > 0 {
			entrou[e.De], entrou[e.Para] = true, true
		}
	}
	var externos []string
	for id, n := range nos {
		if !n.Coletada && entrou[id] {
			externos = append(externos, id)
		}
	}
	primeiroDe := func(id string) time.Time {
		var t time.Time
		for _, e := range arestas {
			if (e.De == id || e.Para == id) && (t.IsZero() || e.Primeiro.Before(t)) {
				t = e.Primeiro
			}
		}
		return t
	}
	sort.Slice(externos, func(i, j int) bool {
		a, b := primeiroDe(externos[i]), primeiroDe(externos[j])
		if !a.Equal(b) {
			return a.Before(b)
		}
		return externos[i] < externos[j]
	})
	trocar := map[string]string{}
	for i, id := range externos {
		if i >= maxExternosNoMapa {
			trocar[id] = idOutros
		}
	}
	for id, n := range nos {
		if !n.Coletada && !entrou[id] {
			trocar[id] = idSoFalhas
		}
	}
	if len(trocar) > 0 {
		contagem := map[string]int{}
		for id, novo := range trocar {
			contagem[novo]++
			delete(nos, id)
		}
		for novo, n := range contagem {
			rot := fmt.Sprintf("%d endereço(s) que só erraram a senha", n)
			if novo == idOutros {
				rot = fmt.Sprintf("outros %d endereço(s) com acesso", n)
			}
			nos[novo] = &NoMapa{ID: novo, Rotulo: rot, Agrupados: n}
		}
		juntas := map[par]*ArestaMapa{}
		for k, e := range arestas {
			if n, ok := trocar[k.de]; ok {
				k.de = n
			}
			if n, ok := trocar[k.para]; ok {
				k.para = n
			}
			j := juntas[k]
			if j == nil {
				c := *e
				c.De, c.Para = k.de, k.para
				juntas[k] = &c
				continue
			}
			j.Sucessos += e.Sucessos
			j.Falhas += e.Falhas
			for _, c := range e.Contas {
				j.Contas = acrescentar(j.Contas, c, 6)
			}
			for _, p := range e.Protocolos {
				j.Protocolos = acrescentar(j.Protocolos, p, 4)
			}
			if e.Primeiro.Before(j.Primeiro) {
				j.Primeiro = e.Primeiro
			}
			if e.Ultimo.After(j.Ultimo) {
				j.Ultimo = e.Ultimo
			}
		}
		arestas = juntas
	}

	for _, e := range arestas {
		mapa.Arestas = append(mapa.Arestas, *e)
	}
	sort.Slice(mapa.Arestas, func(i, j int) bool {
		a, b := mapa.Arestas[i], mapa.Arestas[j]
		if !a.Primeiro.Equal(b.Primeiro) {
			return a.Primeiro.Before(b.Primeiro)
		}
		return a.De+a.Para < b.De+b.Para
	})
	// Só entram no mapa os nós com alguma seta; a ordem é a do primeiro acesso.
	for id, n := range nos {
		// Vale o primeiro acesso bem-sucedido; as tentativas com falha, que
		// costumam ser ruído da internet, só contam para quem não tem outro.
		n.Primeiro = time.Time{}
		var qualquer time.Time
		for _, e := range mapa.Arestas {
			if e.De != id && e.Para != id {
				continue
			}
			if qualquer.IsZero() || e.Primeiro.Before(qualquer) {
				qualquer = e.Primeiro
			}
			if e.Sucessos > 0 && (n.Primeiro.IsZero() || e.Primeiro.Before(n.Primeiro)) {
				n.Primeiro = e.Primeiro
			}
		}
		if n.Primeiro.IsZero() {
			n.Primeiro = qualquer
		}
		if !n.Primeiro.IsZero() {
			mapa.Nos = append(mapa.Nos, *n)
			if !n.Coletada && n.Interno && n.Agrupados == 0 && entrou[id] {
				mapa.ParaColetar = append(mapa.ParaColetar, n.Rotulo)
			}
		}
	}
	sort.Slice(mapa.Nos, func(i, j int) bool {
		a, b := mapa.Nos[i], mapa.Nos[j]
		if !a.Primeiro.Equal(b.Primeiro) {
			return a.Primeiro.Before(b.Primeiro)
		}
		if a.Coletada != b.Coletada {
			return !a.Coletada // a origem vem antes do destino no mesmo instante
		}
		return a.ID < b.ID
	})
	sort.Strings(mapa.ParaColetar)

	// Mesma conta em várias máquinas em pouco tempo.
	for conta, ls := range porConta {
		sort.Slice(ls, func(i, j int) bool { return ls[i].quando.Before(ls[j].quando) })
		var melhor *ContaEmVarias
		for i := range ls {
			c := ContaEmVarias{Conta: conta, Inicio: ls[i].quando}
			for j := i; j < len(ls) && ls[j].quando.Sub(ls[i].quando) <= janelaContaEmVarias; j++ {
				antes := len(c.Maquinas)
				c.Maquinas = acrescentar(c.Maquinas, ls[j].maquina, 1000)
				c.Origens = acrescentar(c.Origens, ls[j].origem, 8)
				if len(c.Maquinas) > antes {
					c.Fim = ls[j].quando
				}
			}
			if len(c.Maquinas) >= minMaquinasPorConta && (melhor == nil || len(c.Maquinas) > len(melhor.Maquinas)) {
				x := c
				melhor = &x
			}
		}
		if melhor != nil {
			mapa.Contas = append(mapa.Contas, *melhor)
		}
	}
	sort.Slice(mapa.Contas, func(i, j int) bool {
		if len(mapa.Contas[i].Maquinas) != len(mapa.Contas[j].Maquinas) {
			return len(mapa.Contas[i].Maquinas) > len(mapa.Contas[j].Maquinas)
		}
		return mapa.Contas[i].Conta < mapa.Contas[j].Conta
	})

	sort.SliceStable(mapa.Linha, func(i, j int) bool { return mapa.Linha[i].Horario.Before(mapa.Linha[j].Horario) })
	if len(mapa.Linha) > maxLinhaFrota {
		mapa.LinhaOmitiu = len(mapa.Linha) - maxLinhaFrota
		mapa.Linha = mapa.Linha[mapa.LinhaOmitiu:]
	}
	return mapa
}

// Desenho devolve o mapa em SVG: uma coluna por etapa (quem acessa fica à
// esquerda de quem é acessado, pela ordem do primeiro acesso), as setas com a
// conta e a contagem. Vazio quando há nós demais para um desenho legível.
func (m *Mapa) Desenho() template.HTML {
	if m == nil || len(m.Nos) == 0 || len(m.Nos) > maxNosNoDesenho {
		return ""
	}
	pos := map[string]int{}
	for i, n := range m.Nos {
		pos[n.ID] = i
	}
	nivel := make([]int, len(m.Nos))
	for i, n := range m.Nos { // os nós já estão na ordem do primeiro acesso
		for _, e := range m.Arestas {
			if e.Para == n.ID && e.Sucessos > 0 {
				if o, ok := pos[e.De]; ok && o < i && nivel[o]+1 > nivel[i] {
					nivel[i] = nivel[o] + 1
				}
			}
		}
	}
	const (
		larg, alt   = 190, 46
		passoX      = 430
		vao         = passoX - larg // espaço entre duas colunas, onde cabe o rótulo da seta
		passoY      = 78
		margem      = 16
		maxPorNivel = 9
	)
	porNivel := map[int]int{}
	type xy struct{ x, y int }
	onde := map[string]xy{}
	maxX, maxY := 0, 0
	for i, n := range m.Nos {
		nv := nivel[i]
		linha := porNivel[nv]
		porNivel[nv]++
		p := xy{margem + nv*passoX + (linha/maxPorNivel)*40, margem + (linha%maxPorNivel)*passoY}
		onde[n.ID] = p
		maxX, maxY = max(maxX, p.x+larg), max(maxY, p.y+alt+20) // 20: o corredor das setas que pulam colunas
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="mapa" viewBox="0 0 %d %d" width="%d" role="img" aria-label="Mapa dos acessos entre as máquinas">`, maxX+margem, maxY+margem, maxX+margem)
	b.WriteString(`<defs><marker id="ponta" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="context-stroke"/></marker></defs>`)
	for _, e := range m.Arestas {
		o, okO := onde[e.De]
		d, okD := onde[e.Para]
		if !okO || !okD {
			continue
		}
		x1, y1, x2, y2 := o.x+larg, o.y+alt/2, d.x, d.y+alt/2
		if d.x <= o.x { // volta, ou mesma coluna: sai por baixo e entra por baixo
			x1, y1, x2, y2 = o.x+larg/2, o.y+alt, d.x+larg/2, d.y+alt
			if d.y < o.y {
				y1, y2 = o.y, d.y+alt
			}
		}
		classe := "seta"
		if e.Sucessos == 0 {
			classe = "seta falha"
		}
		mx, my := (x1+x2)/2, (y1+y2)/2
		switch {
		case d.x <= o.x:
			fmt.Fprintf(&b, `<path class="%s" d="M%d %dC%d %d %d %d %d %d" marker-end="url(#ponta)"/>`, classe, x1, y1, mx, y1, mx, y2, x2, y2)
		case d.x-o.x > passoX+40:
			// Pula colunas: desce para o corredor entre as linhas, para não
			// passar por trás das máquinas do meio, e só sobe no último vão.
			cy, xa, xb := o.y+alt+16, x1+vao/2, x2-vao
			mx, my = x2-vao/2, (cy+y2)/2
			fmt.Fprintf(&b, `<path class="%s" d="M%d %dC%d %d %d %d %d %dH%dC%d %d %d %d %d %d" marker-end="url(#ponta)"/>`, classe,
				x1, y1, x1+vao/4, y1, x1+vao/4, cy, xa, cy, xb, mx, cy, mx, y2, x2, y2)
		default:
			fmt.Fprintf(&b, `<path class="%s" d="M%d %dC%d %d %d %d %d %d" marker-end="url(#ponta)"/>`, classe, x1, y1, mx, y1, mx, y2, x2, y2)
		}
		rot := ""
		if len(e.Contas) > 0 {
			rot = e.Contas[0]
			if len(e.Contas) > 1 {
				rot += fmt.Sprintf(" +%d", len(e.Contas)-1)
			}
		}
		if e.Sucessos > 0 {
			rot += fmt.Sprintf(" · %d×", e.Sucessos)
		} else {
			rot += fmt.Sprintf(" · %d falha(s)", e.Falhas)
		}
		fmt.Fprintf(&b, `<text class="rot" x="%d" y="%d" text-anchor="middle">%s</text>`, mx, my-5, html.EscapeString(resumir(rot, 34)))
	}
	for _, n := range m.Nos {
		p := onde[n.ID]
		classe, sub, nome := "no", "", n.Rotulo
		switch {
		case n.Coletada:
			classe += " " + map[string]string{"crítico": "critica", "alto": "alta", "moderado": "media", "baixo": "baixa"}[n.Faixa]
			sub = fmt.Sprintf("risco %d (%s)", n.Risco, n.Faixa)
		case n.Agrupados > 0:
			classe, sub, nome = classe+" fora", fmt.Sprintf("%d endereço(s)", n.Agrupados), "só erraram a senha"
			if n.ID == idOutros {
				nome = "outros com acesso"
			}
		case n.Interno:
			classe, sub = classe+" colete", "não coletada: colete esta"
		default:
			classe, sub = classe+" fora", "endereço externo"
		}
		fmt.Fprintf(&b, `<g class="%s"><rect x="%d" y="%d" width="%d" height="%d"/><text class="nome" x="%d" y="%d">%s</text>`, classe, p.x, p.y, larg, alt,
			p.x+10, p.y+19, html.EscapeString(resumir(nome, 26)))
		if sub != "" {
			fmt.Fprintf(&b, `<text class="sub" x="%d" y="%d">%s</text>`, p.x+10, p.y+36, html.EscapeString(sub))
		}
		b.WriteString(`</g>`)
	}
	b.WriteString(`</svg>`)
	return template.HTML(b.String())
}

// Rotulo devolve o nome do nó com o identificador dado.
func (m *Mapa) Rotulo(id string) string {
	for _, n := range m.Nos {
		if n.ID == id {
			return n.Rotulo
		}
	}
	return id
}

// Maquinas devolve as máquinas que aparecem na linha do tempo única.
func (m *Mapa) Maquinas() []string {
	var ms []string
	for _, e := range m.Linha {
		ms = acrescentar(ms, e.Maquina, 500)
	}
	sort.Strings(ms)
	return ms
}
