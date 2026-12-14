package analysis

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Consolidação de várias coletas do mesmo incidente: ordena as máquinas por
// risco, aponta o que é raro (existe em uma só entre máquinas parecidas) e
// mostra em quais máquinas cada indicador de comprometimento apareceu.

// MaquinaConsolidada resume uma coleta.
type MaquinaConsolidada struct {
	Posicao    int            `json:"posicao"`
	Host       string         `json:"host"`
	SO         string         `json:"sistema"`
	Caso       string         `json:"caso"`
	ColetadaEm time.Time      `json:"coleta_utc"`
	Pacote     string         `json:"pacote"`
	Integro    bool           `json:"integridade_ok"`
	Risco      Risco          `json:"risco"`
	Contagem   map[string]int `json:"contagem_por_severidade"`
	Principais []string       `json:"principais_achados,omitempty"`
	Raros      int            `json:"itens_raros"`
	RarosAltos int            `json:"itens_raros_de_peso_alto"`
	IOCs       int            `json:"indicadores_encontrados"`
	Relatorio  string         `json:"relatorio,omitempty"`
}

// ItemRaro é um item de inventário presente em poucas máquinas do mesmo sistema.
type ItemRaro struct {
	SO        string     `json:"sistema"`
	Categoria string     `json:"categoria"`
	Peso      Severidade `json:"peso"`
	Item      string     `json:"item"`
	Maquinas  []string   `json:"maquinas"`
	De        int        `json:"de"` // máquinas do mesmo sistema na consolidação
}

// AchadoFrota é um achado e as máquinas em que ele apareceu.
type AchadoFrota struct {
	Regra      string     `json:"regra"`
	Severidade Severidade `json:"severidade"`
	Titulo     string     `json:"titulo"`
	Tecnica    string     `json:"tecnica,omitempty"`
	Maquinas   []string   `json:"maquinas"`
	De         int        `json:"de"`
}

// Consolidado é o resultado da consolidação.
type Consolidado struct {
	Ferramenta string               `json:"ferramenta"`
	GeradoEm   time.Time            `json:"gerado_em_utc"`
	Maquinas   []MaquinaConsolidada `json:"maquinas"`
	Raros      []ItemRaro           `json:"itens_raros"`
	Achados    []AchadoFrota        `json:"achados_por_maquina"`
	IOCs       []AchadoFrota        `json:"indicadores_por_maquina"`
	TotalIOCs  int                  `json:"total_iocs,omitempty"`
	Mapa       *Mapa                `json:"mapa_do_incidente,omitempty"`
	Avisos     []string             `json:"avisos,omitempty"`
}

// minimoParaRaridade: com menos máquinas do mesmo sistema não dá para dizer
// que algo é raro.
const minimoParaRaridade = 3

var (
	reSID  = regexp.MustCompile(`S-1-5-21(-\d+){3,4}`)
	reGUID = regexp.MustCompile(`(?i)\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?`)
)

// normalizarItem tira do item o que muda de máquina para máquina sem ser
// diferença de verdade: o nome da própria máquina, SIDs e GUIDs.
func normalizarItem(item, host string) string {
	item = reSID.ReplaceAllString(item, "S-1-5-21-*")
	item = reGUID.ReplaceAllString(item, "{guid}")
	if len(host) >= 3 {
		item = regexp.MustCompile(`(?i)`+regexp.QuoteMeta(host)).ReplaceAllString(item, "<host>")
	}
	return strings.Join(strings.Fields(item), " ")
}

// Consolidar analisa cada coleta e cruza os resultados. Quando "saida" não é
// vazia, grava também o relatório individual de cada máquina numa subpasta.
func Consolidar(caminhos []string, op Opcoes, versao, saida string, progresso func(string, ...any)) (*Consolidado, error) {
	if progresso == nil {
		progresso = func(string, ...any) {}
	}
	cons := &Consolidado{Ferramenta: "pentefino-forense " + versao, GeradoEm: time.Now().UTC()}
	type maquina struct {
		rotulo string
		so     string
		inv    inventario
		res    *Resultado
	}
	var ms []maquina
	nomes := map[string]int{}
	for _, cam := range caminhos {
		progresso("analisando %s", cam)
		r, err := Analisar(cam, op, versao)
		if err != nil {
			cons.Avisos = append(cons.Avisos, fmt.Sprintf("%s: não analisada (%v)", cam, err))
			continue
		}
		c, err := Abrir(cam)
		if err != nil {
			cons.Avisos = append(cons.Avisos, fmt.Sprintf("%s: %v", cam, err))
			continue
		}
		inv := inventariar(c)
		c.Fechar()
		rot := r.Coleta.Hostname
		if nomes[strings.ToLower(rot)]++; nomes[strings.ToLower(rot)] > 1 {
			// a mesma máquina coletada mais de uma vez
			rot = fmt.Sprintf("%s (%s)", rot, r.Coleta.Started.UTC().Format("02/01 15:04"))
		}
		host := r.Coleta.Hostname
		norm := inventario{}
		for cat, itens := range inv {
			norm[cat] = map[string]string{}
			for item, arq := range itens {
				norm[cat][normalizarItem(item, host)] = arq
			}
		}
		m := MaquinaConsolidada{Host: rot, SO: r.Coleta.OS, Caso: r.Coleta.CaseID, ColetadaEm: r.Coleta.Started.UTC(),
			Pacote: cam, Integro: r.Integro, Risco: r.Risco, Contagem: r.Contagem}
		for _, a := range r.Achados {
			if a.Severidade >= Alta && len(m.Principais) < 5 {
				m.Principais = append(m.Principais, a.Titulo)
			}
			if a.Categoria == "ioc" {
				m.IOCs++
			}
		}
		if !r.Integro {
			cons.Avisos = append(cons.Avisos, fmt.Sprintf("%s: a integridade do pacote NÃO confere; trate o resultado com reserva", rot))
		}
		if saida != "" {
			sub := nomeArquivo(rot)
			if _, err := r.Gravar(filepath.Join(saida, sub), cam); err == nil {
				m.Relatorio = sub + "/relatorio.html"
			}
		}
		cons.TotalIOCs = r.TotalIOCs
		cons.Maquinas = append(cons.Maquinas, m)
		ms = append(ms, maquina{rot, r.Coleta.OS, norm, r})
	}
	if len(ms) == 0 {
		return cons, fmt.Errorf("nenhuma coleta pôde ser analisada")
	}

	// Mapa do incidente: acessos entre as máquinas.
	doMapa := make([]maquinaDoMapa, len(ms))
	for i, m := range ms {
		doMapa[i] = maquinaDoMapa{m.rotulo, m.res}
	}
	cons.Mapa = montarMapa(doMapa)

	// Raridade: por sistema operacional.
	porSO := map[string][]int{}
	for i, m := range ms {
		porSO[m.so] = append(porSO[m.so], i)
	}
	raroDe := map[string][2]int{} // rótulo -> [raros, raros de peso alto]
	for so, idx := range porSO {
		if len(idx) < minimoParaRaridade {
			cons.Avisos = append(cons.Avisos, fmt.Sprintf("raridade não calculada para %s: há %d máquina(s) e são precisas pelo menos %d para comparar", so, len(idx), minimoParaRaridade))
			continue
		}
		for cat, peso := range pesoCategoria {
			// Todas as máquinas do sistema contam: um arquivo que só existe na
			// máquina atacada (ld.so.preload, um cron novo) é o caso mais raro.
			com := idx
			limite := len(com) / 10 // em frota grande, raro é até 10% das máquinas
			if limite < 1 {
				limite = 1
			}
			onde := map[string][]string{}
			for _, i := range com {
				for item := range ms[i].inv[cat] {
					onde[item] = append(onde[item], ms[i].rotulo)
				}
			}
			for item, maqs := range onde {
				if len(maqs) > limite {
					continue
				}
				sort.Strings(maqs)
				cons.Raros = append(cons.Raros, ItemRaro{SO: so, Categoria: cat, Peso: peso, Item: item, Maquinas: maqs, De: len(com)})
				for _, m := range maqs {
					v := raroDe[m]
					v[0]++
					if peso >= Alta {
						v[1]++
					}
					raroDe[m] = v
				}
			}
		}
	}
	sort.Slice(cons.Raros, func(i, j int) bool {
		a, b := cons.Raros[i], cons.Raros[j]
		switch {
		case a.Peso != b.Peso:
			return a.Peso > b.Peso
		case a.Categoria != b.Categoria:
			return a.Categoria < b.Categoria
		case a.Maquinas[0] != b.Maquinas[0]:
			return a.Maquinas[0] < b.Maquinas[0]
		}
		return a.Item < b.Item
	})

	// Achados e indicadores: em quais máquinas cada um apareceu.
	type chave struct{ regra, item string }
	grupos := map[chave]*AchadoFrota{}
	var ordem []chave
	for _, m := range ms {
		visto := map[chave]bool{}
		for _, a := range m.res.Achados {
			if a.Severidade < Media {
				continue
			}
			k := chave{a.Regra, normalizarItem(a.Titulo, m.res.Coleta.Hostname)}
			if visto[k] {
				continue
			}
			visto[k] = true
			g := grupos[k]
			if g == nil {
				g = &AchadoFrota{Regra: a.Regra, Severidade: a.Severidade, Titulo: k.item, Tecnica: a.Tecnica, De: len(ms)}
				grupos[k] = g
				ordem = append(ordem, k)
			}
			g.Maquinas = append(g.Maquinas, m.rotulo)
		}
	}
	for _, k := range ordem {
		g := *grupos[k]
		if strings.HasPrefix(g.Regra, "ioc.") {
			cons.IOCs = append(cons.IOCs, g)
		} else {
			cons.Achados = append(cons.Achados, g)
		}
	}
	porGravidade := func(as []AchadoFrota) {
		sort.SliceStable(as, func(i, j int) bool {
			if as[i].Severidade != as[j].Severidade {
				return as[i].Severidade > as[j].Severidade
			}
			return len(as[i].Maquinas) < len(as[j].Maquinas) // o mais raro primeiro
		})
	}
	porGravidade(cons.Achados)
	porGravidade(cons.IOCs)

	for i := range cons.Maquinas {
		v := raroDe[cons.Maquinas[i].Host]
		cons.Maquinas[i].Raros, cons.Maquinas[i].RarosAltos = v[0], v[1]
	}
	sort.SliceStable(cons.Maquinas, func(i, j int) bool {
		a, b := cons.Maquinas[i], cons.Maquinas[j]
		switch {
		case a.Risco.Pontuacao != b.Risco.Pontuacao:
			return a.Risco.Pontuacao > b.Risco.Pontuacao
		case a.IOCs != b.IOCs:
			return a.IOCs > b.IOCs
		case a.RarosAltos != b.RarosAltos:
			return a.RarosAltos > b.RarosAltos
		}
		return a.Raros > b.Raros
	})
	for i := range cons.Maquinas {
		cons.Maquinas[i].Posicao = i + 1
	}
	return cons, nil
}

func nomeArquivo(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '.' || r == '-' || r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return r
		}
		return '_'
	}, s)
}

// Gravar escreve consolidado.html e consolidado.json na pasta.
func (c *Consolidado) Gravar(dir string) ([]string, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	js := filepath.Join(dir, "consolidado.json")
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(js, append(b, '\n'), 0o640); err != nil {
		return nil, err
	}
	ht := filepath.Join(dir, "consolidado.html")
	f, err := os.Create(ht)
	if err != nil {
		return nil, err
	}
	if err := c.HTML(f); err != nil {
		f.Close()
		return nil, err
	}
	return []string{ht, js}, f.Close()
}

// limiteRarosHTML: no HTML, quantos itens raros de cada categoria aparecem
// por sistema (o JSON traz todos).
const limiteRarosHTML = 40

// HTML escreve o relatório consolidado.
func (c *Consolidado) HTML(w io.Writer) error {
	type grupoRaro struct {
		SO, Categoria string
		Peso          Severidade
		Itens         []ItemRaro
		Cortados      int
	}
	var grupos []grupoRaro
	for _, r := range c.Raros {
		n := len(grupos)
		if n == 0 || grupos[n-1].SO != r.SO || grupos[n-1].Categoria != r.Categoria {
			grupos = append(grupos, grupoRaro{SO: r.SO, Categoria: r.Categoria, Peso: r.Peso})
			n++
		}
		if len(grupos[n-1].Itens) < limiteRarosHTML {
			grupos[n-1].Itens = append(grupos[n-1].Itens, r)
		} else {
			grupos[n-1].Cortados++
		}
	}
	return tplConsolidado.Execute(w, map[string]any{"C": c, "Grupos": grupos, "Total": len(c.Maquinas)})
}

var tplConsolidado = template.Must(template.New("consolidado").Funcs(template.FuncMap{
	"junta": func(s []string) string { return strings.Join(s, ", ") },
	"data":  func(t time.Time) string { return t.Format("02/01/2006 15:04") + " UTC" },
	"hora":  func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05") },
	"classe": func(s Severidade) string {
		return [...]string{"info", "baixa", "media", "alta", "critica"}[s]
	},
	"faixa": func(f string) string {
		return map[string]string{"crítico": "critica", "alto": "alta", "moderado": "media", "baixo": "baixa"}[f]
	},
}).Parse(`<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
` + iconeHTML + `<title>Consolidado da triagem</title>
<style>` + cssIdentidade + `
.card{overflow-x:auto}h3{margin:18px 0 6px}
.mapa{display:block;max-width:none;margin:8px 0;font-family:var(--sans)}
.mapa .seta{fill:none;stroke:var(--tinta);stroke-width:1.4}.mapa .seta.falha{stroke:var(--mut);stroke-dasharray:5 4}
.mapa text{text-transform:none;letter-spacing:0}
.mapa .rot{font:11px var(--mono);fill:var(--tinta);paint-order:stroke;stroke:var(--folha);stroke-width:4px}
.mapa .no rect{fill:var(--folha);stroke:var(--c,var(--regua));stroke-width:2}.mapa .no.fora rect{stroke:var(--mut);stroke-dasharray:3 3}
.mapa .no.colete rect{stroke:var(--alta);stroke-dasharray:6 3}
.mapa .nome{font:600 13px var(--sans);fill:var(--tinta)}.mapa .sub{font:11px var(--mono);fill:var(--mut)}.mapa .no.colete .sub{fill:var(--alta)}
#lf-filtro{margin:6px 0 10px;font:inherit;padding:3px 6px}
.nota{display:inline-block;min-width:46px;text-align:center;font:700 16px var(--mono);color:var(--c);border:2px solid var(--c);padding:1px 6px}
td a{color:inherit}
@media print{header{background:none;color:#000}.marca{color:#000}}
</style></head><body>
<header><div class="topo">
  <div class="marca">` + marcaSVG + `pentefino-forense</div>
  <h1>Consolidado da triagem</h1>
  <dl class="ficha"><div><dt>Máquinas</dt><dd>{{.Total}}</dd></div><div><dt>Gerado em</dt><dd>{{data .C.GeradoEm}}</dd></div><div><dt>Ferramenta</dt><dd>{{.C.Ferramenta}}</dd></div></dl>
</div></header><div class="escala"></div>
<main>
{{if .C.Avisos}}<div class="card"><h2>Avisos</h2><ul>{{range .C.Avisos}}<li>{{.}}</li>{{end}}</ul></div>{{end}}
<div class="card"><h2>Máquinas por ordem de risco</h2>
<p class="mut">A nota (0 a 100) é a mesma do relatório de cada máquina. No empate, vêm antes as que têm indicadores de comprometimento e mais itens raros de peso alto.</p>
<table><tr><th>#</th><th>Máquina</th><th>Sistema</th><th>Risco</th><th>Achados</th><th>Raros</th><th>IOC</th><th>Principais achados</th></tr>
{{range .C.Maquinas}}<tr><td>{{.Posicao}}</td>
<td>{{if .Relatorio}}<a href="{{.Relatorio}}"><b>{{.Host}}</b></a>{{else}}<b>{{.Host}}</b>{{end}}<br><span class="mut">{{data .ColetadaEm}}{{if not .Integro}} · integridade NÃO confere{{end}}</span></td>
<td>{{.SO}}</td><td><span class="nota {{faixa .Risco.Faixa}}">{{.Risco.Pontuacao}}</span><br><span class="mut">{{.Risco.Faixa}}</span></td>
<td style="white-space:nowrap">{{index .Contagem "crítica"}} crít. · {{index .Contagem "alta"}} alta · {{index .Contagem "média"}} média</td>
<td>{{.Raros}}{{if .RarosAltos}} <span class="mut">({{.RarosAltos}} de peso alto)</span>{{end}}</td><td>{{.IOCs}}</td>
<td>{{if .Principais}}<ul>{{range .Principais}}<li>{{.}}</li>{{end}}</ul>{{else}}<span class="mut">nenhum de severidade alta</span>{{end}}</td></tr>{{end}}
</table></div>

{{with .C.Mapa}}<div class="card" id="mapa"><h2>Mapa do incidente</h2>
<p class="mut">Cada seta é um logon que uma máquina registrou vindo de outro endereço (ou, no Windows, o uso de credenciais para chegar a outra máquina). Quem acessa fica à esquerda de quem é acessado, pela ordem do primeiro acesso. Seta tracejada: só tentativas com falha. É hipótese de trabalho: a seta prova o logon, não quem estava no teclado. Administração remota e monitoramento também aparecem aqui.</p>
{{if .ParaColetar}}<p><b>Máquinas internas de onde vieram acessos e que não estão nesta consolidação: {{junta .ParaColetar}}.</b> Colete-as: o caminho do incidente pode continuar por elas.</p>{{end}}
{{if .Desenho}}<div style="overflow-x:auto">{{.Desenho}}</div>{{else}}<p class="mut">São nós demais para um desenho legível; use a tabela abaixo.</p>{{end}}
<table><tr><th>De</th><th>Para</th><th>Contas</th><th>Como</th><th>Sucessos</th><th>Falhas</th><th>Primeiro</th><th>Último</th></tr>
{{range .Arestas}}<tr><td>{{$.C.Mapa.Rotulo .De}}</td><td>{{$.C.Mapa.Rotulo .Para}}</td><td>{{junta .Contas}}</td><td>{{junta .Protocolos}}</td><td>{{.Sucessos}}</td><td>{{.Falhas}}</td><td style="white-space:nowrap">{{data .Primeiro}}</td><td style="white-space:nowrap">{{data .Ultimo}}</td></tr>{{end}}
</table>
{{if .Contas}}<h3>Mesma conta em várias máquinas em até uma hora</h3>
<p class="mut">É o desenho de quem percorre a rede com uma credencial roubada. Também é o de um administrador ou de uma ferramenta de gestão: confirme com a equipe.</p>
<table><tr><th>Conta</th><th>Máquinas</th><th>Vindo de</th><th>Início</th><th>Fim</th></tr>
{{range .Contas}}<tr><td><b>{{.Conta}}</b></td><td>{{len .Maquinas}}: {{junta .Maquinas}}</td><td>{{junta .Origens}}</td><td style="white-space:nowrap">{{data .Inicio}}</td><td style="white-space:nowrap">{{data .Fim}}</td></tr>{{end}}
</table>{{end}}</div>
{{if .Linha}}<div class="card" id="linha-unica"><h2>Linha do tempo de todas as máquinas</h2>
<p class="mut">Os acessos bem-sucedidos vindos de outros endereços e os achados de severidade média ou maior que têm data, de todas as máquinas, numa ordem só. Os horários são os que cada máquina registrou: relógios desacertados entre elas mudam a ordem.{{if .LinhaOmitiu}} Os {{.LinhaOmitiu}} eventos mais antigos ficaram de fora; a lista completa está no consolidado.json.{{end}}</p>
<label>Máquina: <select id="lf-filtro"><option value="">todas</option>{{range .Maquinas}}<option>{{.}}</option>{{end}}</select></label>
<table id="lf"><tr><th style="width:150px">Horário (UTC)</th><th style="width:18%">Máquina</th><th style="width:90px">Tipo</th><th>O que aconteceu</th></tr>
{{range .Linha}}<tr data-m="{{.Maquina}}"><td style="white-space:nowrap">{{hora .Horario}}</td><td>{{.Maquina}}</td><td>{{if eq .Tipo "achado"}}<span class="sev {{classe .Severidade}}">{{.Severidade}}</span>{{else}}acesso{{end}}</td><td>{{.Descricao}}</td></tr>{{end}}
</table></div>
<script>(function(){var s=document.getElementById('lf-filtro');if(!s)return;s.onchange=function(){document.querySelectorAll('#lf tr[data-m]').forEach(function(r){r.style.display=(!s.value||r.dataset.m===s.value)?'':'none'})}})();</script>{{end}}{{end}}

<div class="card"><h2>Indicadores de comprometimento por máquina</h2>
{{if .C.IOCs}}<table><tr><th>Indicador</th><th>Máquinas</th></tr>
{{range .C.IOCs}}<tr><td>{{.Titulo}}</td><td>{{len .Maquinas}} de {{.De}}: {{junta .Maquinas}}</td></tr>{{end}}</table>
{{else}}<p class="mut">{{if .C.TotalIOCs}}Nenhum dos {{.C.TotalIOCs}} indicadores informados foi encontrado.{{else}}Nenhum arquivo de indicadores foi informado (opção <code>-ioc</code>).{{end}}</p>{{end}}</div>

<div class="card"><h2>Itens raros</h2>
<p class="mut">Itens de inventário que existem em uma só máquina (ou em até 10% delas, em frota grande) entre as do mesmo sistema. Raro não é malicioso: é por onde começar a olhar. Compare coletas feitas com o mesmo perfil, senão o que um perfil não coleta parece raro nas outras. Nome da máquina, SIDs e GUIDs são desconsiderados na comparação.</p>
{{if .Grupos}}{{range .Grupos}}<h3><span class="sev {{classe .Peso}}">{{.Peso}}</span> {{.Categoria}} <span class="mut">({{.SO}})</span></h3>
<table><tr><th style="width:22%">Máquina</th><th>Item</th></tr>
{{range .Itens}}<tr><td>{{junta .Maquinas}} <span class="mut">({{len .Maquinas}} de {{.De}})</span></td><td><code>{{.Item}}</code></td></tr>{{end}}</table>
{{if .Cortados}}<p class="mut">e mais {{.Cortados}} item(ns) nesta categoria; a lista completa está no consolidado.json.</p>{{end}}{{end}}
{{else}}<p class="mut">Nenhum item raro (ou máquinas insuficientes para comparar).</p>{{end}}</div>

<div class="card"><h2>Achados por máquina</h2>
<p class="mut">Achados de severidade média ou maior. O que aparece em todas as máquinas costuma ser característica do ambiente; o que aparece em uma só merece atenção primeiro.</p>
{{if .C.Achados}}<table><tr><th>Sev.</th><th>Achado</th><th>Máquinas</th></tr>
{{range .C.Achados}}<tr><td><span class="sev {{classe .Severidade}}">{{.Severidade}}</span></td><td>{{.Titulo}}{{if .Tecnica}} <span class="mut">({{.Tecnica}})</span>{{end}}</td>
<td>{{len .Maquinas}} de {{.De}}: {{junta .Maquinas}}</td></tr>{{end}}</table>
{{else}}<p class="mut">Nenhum achado de severidade média ou maior.</p>{{end}}</div>
</main><div class="escala"></div><footer>Consolidado gerado por {{.C.Ferramenta}} · raro não é malicioso: é por onde começar a olhar.</footer></body></html>
`))
