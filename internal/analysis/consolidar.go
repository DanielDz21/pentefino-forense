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
	cons := &Consolidado{Ferramenta: "triagem-forense " + versao, GeradoEm: time.Now().UTC()}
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
	"classe": func(s Severidade) string {
		return [...]string{"info", "baixa", "media", "alta", "critica"}[s]
	},
	"faixa": func(f string) string {
		return map[string]string{"crítico": "critica", "alto": "alta", "moderado": "media", "baixo": "baixa"}[f]
	},
}).Parse(`<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Consolidado da triagem</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--tx:#1d2330;--mut:#5b6474;--bd:#e2e5ea;--critica:#b4231b;--alta:#d9622b;--media:#c99a06;--baixa:#3a7bd5;--info:#6b7685}
@media (prefers-color-scheme:dark){:root{--bg:#12151b;--card:#1b2029;--tx:#e6e9ee;--mut:#9aa3b2;--bd:#2b3240}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--tx)}
header{background:#14213d;color:#fff;padding:28px 32px}header h1{margin:0 0 4px;font-size:24px}header p{margin:0;opacity:.85}
main{max-width:1180px;margin:0 auto;padding:24px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:18px 20px;margin:0 0 18px;overflow-x:auto}
h2{font-size:18px;margin:0 0 10px}h3{font-size:15px;margin:16px 0 6px}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--bd);vertical-align:top}
th{color:var(--mut);font-weight:600;white-space:nowrap}
.nota{display:inline-block;min-width:44px;text-align:center;font-weight:700;color:#fff;border-radius:6px;padding:2px 8px}
.critica{background:var(--critica)}.alta{background:var(--alta)}.media{background:var(--media)}.baixa{background:var(--baixa)}.info{background:var(--info)}
.sev{display:inline-block;color:#fff;border-radius:4px;padding:0 7px;font-size:12px;font-weight:600}
.mut{color:var(--mut)}code{font:13px ui-monospace,Consolas,monospace;word-break:break-all}
ul{margin:4px 0;padding-left:18px}a{color:inherit}
</style></head><body>
<header><h1>Consolidado da triagem</h1><p>{{.Total}} máquina(s) · gerado em {{data .C.GeradoEm}} · {{.C.Ferramenta}}</p></header>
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
</main></body></html>
`))
