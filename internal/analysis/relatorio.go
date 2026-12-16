package analysis

import (
	"encoding/json"
	"html/template"
	"io"
	"sort"
	"strings"
	"time"
)

// limiteEventosHTML é uma proteção: a linha do tempo inteira vai embutida no
// relatório e o navegador a filtra em blocos. Passou de 20 mil para 250 mil
// quando os dados ganharam o formato compacto de dadosLinhaDoTempo; acima
// disso ficam os destaques e os eventos mais recentes, e o relatório avisa.
const limiteEventosHTML = 250000

// dadosLinhaDoTempo é a linha do tempo no formato embutido no HTML: fonte, tipo
// e arquivo viram índices de uma lista de valores distintos, e cada evento é
// uma lista curta [segundos desde 1970, fonte, tipo, descrição, arquivo+1,
// nível+1, destaque], sem os campos vazios do fim.
type dadosLinhaDoTempo struct {
	Fontes   []string `json:"f"`
	Tipos    []string `json:"ti"`
	Arquivos []string `json:"a"`
	Niveis   []string `json:"n"`
	Eventos  [][]any  `json:"e"`
}

func compactarEventos(ev []Evento) dadosLinhaDoTempo {
	d := dadosLinhaDoTempo{Fontes: []string{}, Tipos: []string{}, Arquivos: []string{}, Niveis: []string{}, Eventos: make([][]any, 0, len(ev))}
	indice := func(lista *[]string, onde map[string]int, v string) int {
		i, ok := onde[v]
		if !ok {
			i = len(*lista)
			onde[v] = i
			*lista = append(*lista, v)
		}
		return i
	}
	fontes, tipos, arquivos, niveis := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	for _, e := range ev {
		l := []any{e.Horario.UTC().Unix(), indice(&d.Fontes, fontes, e.Fonte), indice(&d.Tipos, tipos, e.Tipo), e.Descricao}
		a, n := 0, 0
		if e.Arquivo != "" {
			a = indice(&d.Arquivos, arquivos, e.Arquivo) + 1
		}
		if e.Nivel != "" {
			n = indice(&d.Niveis, niveis, e.Nivel) + 1
		}
		switch {
		case e.Destaque:
			l = append(l, a, n, 1)
		case n > 0:
			l = append(l, a, n)
		case a > 0:
			l = append(l, a)
		}
		d.Eventos = append(d.Eventos, l)
	}
	return d
}

// origemDoAchado diz de onde veio a regra, para o filtro do relatório.
func origemDoAchado(a Achado) string {
	switch {
	case a.Sigma != nil || strings.HasPrefix(a.Regra, "sigma."):
		return "Sigma"
	case strings.HasPrefix(a.Regra, "base."):
		return "linha de base"
	case strings.HasPrefix(a.Regra, "ioc.") || strings.HasPrefix(a.Regra, "yara."):
		return "IOC e YARA"
	case strings.HasPrefix(a.Regra, "equipe."):
		return "regra da equipe"
	}
	return "regra do Pente-fino"
}

// HTML gera o relatório de triagem autossuficiente (sem recursos externos).
func (r *Resultado) HTML(w io.Writer) error {
	ev := r.Eventos
	cortados := 0
	if len(ev) > limiteEventosHTML {
		// mantém os destaques e os eventos mais recentes
		var dest, outros []Evento
		for _, e := range ev {
			if e.Destaque {
				dest = append(dest, e)
			} else {
				outros = append(outros, e)
			}
		}
		manter := limiteEventosHTML - len(dest)
		if manter < 0 {
			manter = 0
		}
		cortados = len(outros) - manter
		outros = outros[len(outros)-manter:]
		ev = append(dest, outros...)
		sort.SliceStable(ev, func(i, j int) bool { return ev[i].Horario.Before(ev[j].Horario) })
	}
	js, err := json.Marshal(compactarEventos(ev)) // json.Marshal já escapa <, > e &
	if err != nil {
		return err
	}
	dados := map[string]any{
		"R": r, "M": r.Coleta, "Eventos": ev, "Cortados": cortados, "EventosJSON": template.JS(js),
		"Sevs": []Severidade{Critica, Alta, Media, Baixa, Info},
	}
	return tpl.Execute(w, dados)
}

var tpl = template.Must(template.New("r").Funcs(template.FuncMap{
	"cls": func(s Severidade) string { return [...]string{"info", "baixa", "media", "alta", "critica"}[s] },
	"t": func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format("2006-01-02 15:04:05")
	},
	"tp": func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.UTC().Format("2006-01-02 15:04:05") + " UTC"
	},
	"dur":    func(a, b time.Time) string { return b.Sub(a).Round(time.Second).String() },
	"cnt":    func(m map[string]int, s Severidade) int { return m[s.String()] },
	"origem": origemDoAchado,
	"unix": func(t *time.Time) int64 {
		if t == nil {
			return 0
		}
		return t.UTC().Unix()
	},
	"faixaCls": func(f string) string {
		return map[string]string{"crítico": "critica", "alto": "alta", "moderado": "media", "baixo": "ok"}[f]
	},
}).Parse(htmlTpl))

const htmlTpl = `<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Relatório de triagem: {{.M.Hostname}} · caso {{.M.CaseID}}</title>
` + iconeHTML + `
<style>` + cssIdentidade + `
.veredito{display:grid;grid-template-columns:auto 1fr;gap:6px 30px;align-items:center;background:var(--folha);border:1px solid var(--regua);border-top:5px solid var(--n);padding:20px 24px 14px;margin:26px 0 0}
.placar{text-align:center;color:var(--n)}.placar b{display:block;font:600 68px/1 var(--serif)}.placar span{font:600 11px var(--mono);text-transform:uppercase;letter-spacing:.08em}
.frase{font:600 23px/1.3 var(--serif);margin:2px 0 0}
.metro{grid-column:1/-1;height:12px;margin:10px 0 4px;border:1px solid var(--tinta);position:relative}
.metro i{display:block;height:100%;background:var(--n)}
.metro::after{content:"";position:absolute;inset:0;background:repeating-linear-gradient(90deg,transparent 0 calc(10% - 1px),var(--tinta) calc(10% - 1px) 10%)}
.veredito .ajuda{grid-column:1/-1;margin:2px 0}
.cont{display:grid;grid-template-columns:repeat(5,1fr);margin:14px 0 0;border:1px solid var(--regua);background:var(--folha)}
.cont button{border:0;border-right:1px solid var(--regua);border-top:4px solid var(--c);background:none;color:var(--tinta);padding:8px 14px 10px;cursor:pointer;text-align:left;font:600 11px var(--mono);text-transform:uppercase;letter-spacing:.08em}
.cont button:last-child{border-right:0}.cont button b{display:block;font:600 30px/1.1 var(--serif);letter-spacing:0}
.cont button.on{background:var(--tinta);color:var(--papel)}
details.ajuda{margin-top:10px}summary{cursor:pointer}
#achados{margin-top:30px;border-top:2px solid var(--tinta);padding-top:14px}
details.achado{border-bottom:1px solid var(--regua);border-left:4px solid var(--c);background:var(--folha)}
details.achado:first-of-type{border-top:1px solid var(--regua)}
details.achado summary{padding:11px 14px;list-style:none;display:flex;align-items:baseline;flex-wrap:wrap;gap:2px 4px}
details.achado summary::-webkit-details-marker{display:none}
details.achado summary::before{content:"+";font:14px var(--mono);color:var(--mut);width:18px}
details.achado[open] summary::before{content:"\2212"}
details.achado .corpo{padding:0 18px 14px 36px}
.tag{font:12px var(--mono);color:var(--mut);margin-left:auto}.tag a{color:inherit}
.lbl{margin:12px 0 2px}
pre{border-left:2px solid var(--regua);padding:4px 12px;white-space:pre-wrap;word-break:break-all;font-size:12.5px;margin:6px 0}
pre b{color:var(--marca)}
th{position:sticky;top:0}td.d{word-break:break-word}tr.dest td{background:rgba(194,80,26,.11)}
.tabela{max-height:640px;overflow:auto;border:1px solid var(--regua);background:var(--folha)}
input[type=search]{width:100%;padding:8px 10px;border:1px solid var(--regua);border-bottom:2px solid var(--tinta);border-radius:0;background:var(--folha);color:var(--tinta);margin:0 0 10px;font:14px var(--sans)}
main button:not([data-sev]){font:12px var(--mono);border:1px solid var(--tinta);background:none;color:var(--tinta);padding:4px 10px;cursor:pointer}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:10px 24px}.grid span{display:block}
.hist{display:flex;align-items:flex-end;gap:1px;height:90px;border-bottom:1px solid var(--tinta);margin:6px 0 2px;cursor:crosshair}
.hist div{flex:1;background:var(--mut);min-width:2px;position:relative}.hist div i{position:absolute;left:0;right:0;bottom:0;background:var(--alta)}
.hist div:hover,.hist div.sel{background:var(--tinta)}
.eixo{display:flex;justify-content:space-between;font:11px var(--mono);color:var(--mut)}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0}.chips label{border:1px solid var(--regua);background:var(--folha);padding:2px 9px;font:12px var(--mono);cursor:pointer}
.chips input{margin:0 5px 0 0}
.filtros-ach{display:grid;grid-template-columns:repeat(3,1fr);gap:0 10px;margin:0 0 12px}.filtros-ach input{grid-column:1/-1}
.filtros-ach select{padding:7px 8px;border:1px solid var(--regua);border-bottom:2px solid var(--tinta);border-radius:0;background:var(--folha);color:var(--tinta);font:13px var(--sans);margin:0 0 10px;min-width:0}
.filtros-ach>button,.filtros-ach>span{align-self:center;justify-self:start}.filtros-ach[hidden]{display:none}
button.na-linha{margin-top:10px}mark{background:rgba(194,80,26,.28);color:inherit}
@media (max-width:640px){.filtros-ach{grid-template-columns:1fr}}td.n span{display:inline-block;width:9px;height:9px}
.aviso{border-top-color:var(--media)}.ok,.nok{font-weight:600}.ok{color:var(--ok)}.nok{color:var(--critica)}
.ajuda li{margin:2px 0}
.longa{content-visibility:auto;contain-intrinsic-size:auto 700px}
.hist-inc ol{list-style:none;margin:10px 0 0;padding:0;border-left:2px solid var(--tinta)}
.hist-inc li{position:relative;padding:0 0 13px 18px;border-left:4px solid var(--c);margin-left:-3px}
.hist-inc li:last-child{padding-bottom:2px}
.hist-inc .qd{font:12px var(--mono);color:var(--mut);text-transform:uppercase;letter-spacing:.04em}
.hist-inc .oq{font:600 16px/1.35 var(--serif)}
.hist-inc .dt{font:12px/1.4 var(--mono);color:var(--mut);overflow-wrap:anywhere}
.hist-inc h3{margin-top:18px}
.duas{display:grid;grid-template-columns:1fr 1fr;gap:0 28px}.duas ul{margin:6px 0 0;padding-left:18px}.duas li{margin:5px 0}
@media (max-width:640px){.duas{grid-template-columns:1fr}}
@media (max-width:640px){.veredito{grid-template-columns:1fr}.placar{text-align:left}.cont{grid-template-columns:repeat(2,1fr)}h1{font-size:27px}}
@media print{.cont,input,select,nav,main button{display:none}details{page-break-inside:avoid}.tabela{max-height:none}.longa{content-visibility:visible}header{background:none;color:#000}.marca{color:#000}}
</style></head><body>
<header><div class="topo">
  <div class="marca">` + marcaSVG + `pentefino-forense</div>
  <h1>Relatório de triagem</h1>
  <dl class="ficha"><div><dt>Caso</dt><dd>{{.M.CaseID}}</dd></div><div><dt>Equipamento</dt><dd>{{.M.Hostname}}</dd></div><div><dt>Sistema</dt><dd>{{.M.OS}}/{{.M.Arch}}</dd></div><div><dt>Coleta (UTC)</dt><dd>{{t .M.Started}}</dd></div><div><dt>Perfil</dt><dd>{{.M.Profile}}</dd></div></dl>
  <nav>{{if .R.Historia}}<a href="#historia">O que aconteceu</a>{{end}}<a href="#achados">Achados</a>{{if .R.Mudancas}}<a href="#mudancas">O que mudou</a>{{end}}{{if .R.Windows}}{{if .R.Windows.Alcance}}<a href="#alcance">Alcance</a>{{end}}{{if .R.Windows.Execucoes}}<a href="#execucoes">Programas executados</a>{{end}}{{if .R.Windows.Rede}}<a href="#rede">Uso de rede</a>{{end}}{{if .R.Windows.USB}}<a href="#usb">USB</a>{{end}}{{if .R.Windows.Recentes}}<a href="#recentes">Arquivos abertos</a>{{end}}{{end}}{{if .R.Memoria}}<a href="#memoria">Memória</a>{{end}}{{if .R.Linux}}<a href="#linux">Sessões e contêineres</a>{{end}}{{if .R.Downloads}}<a href="#downloads">Downloads</a>{{end}}<a href="#linha">Linha do tempo</a><a href="#coleta">Coleta</a><a href="comunicado_anpd_rascunho.html">Rascunho ANPD</a></nav>
</div></header><div class="escala"></div>
<main>
<section class="veredito" style="--n:var(--{{cls .R.Nivel}})">
  <div class="placar" style="--n:var(--{{faixaCls .R.Risco.Faixa}})"><b>{{.R.Risco.Pontuacao}}</b><span>de 100 · risco {{.R.Risco.Faixa}}</span></div>
  <div><div class="rot">Conclusão da triagem</div><p class="frase">{{.R.Veredito}}</p></div>
  <div class="metro" style="--n:var(--{{faixaCls .R.Risco.Faixa}})" title="nota de risco: {{.R.Risco.Pontuacao}} de 100"><i style="width:{{.R.Risco.Pontuacao}}%"></i></div>
  <p class="ajuda">Integridade da coleta: {{if .R.Integro}}<span class="ok">íntegra, todos os hashes conferem</span>{{else}}<span class="nok">DIVERGENTE</span>{{end}}{{if .R.ArquivoBase}} · comparada com a linha de base <b>{{.R.ArquivoBase}}</b>{{end}}{{if .R.TotalIOCs}} · {{.R.TotalIOCs}} indicadores (IOCs) verificados{{end}}</p>
  <p class="ajuda">Como a nota foi calculada: {{range $i, $c := .R.Risco.Componentes}}{{if $i}}; {{end}}{{$c}}{{end}}.{{if .R.Risco.Taticas}} Categorias: {{range $i, $c := .R.Risco.Taticas}}{{if $i}}, {{end}}{{$c}}{{end}}.{{end}} A nota serve para priorizar máquinas; não é probabilidade.</p>
  {{with .R.Sigma}}<p class="ajuda">Logs de eventos: {{.Eventos}} eventos de {{len .Arquivos}} arquivo(s) EVTX avaliados por {{.Regras}} regras Sigma ({{.Pacote}}){{if .Corrompidos}}; {{.Corrompidos}} registros corrompidos ignorados{{end}}; {{.Deteccoes}} evento(s) detectado(s).</p>{{end}}
</section>

{{with .R.Historia}}
<section class="card hist-inc" id="historia"><h2>O que aconteceu, em ordem</h2>
<p class="ajuda">Montado a partir dos achados de severidade média ou maior, pela data de cada um. É uma hipótese de trabalho para orientar a resposta, não uma conclusão: cada passo corresponde a um achado, detalhado mais abaixo.{{if .Fases}} Etapas com indício: {{range $i, $f := .Fases}}{{if $i}}, {{end}}{{$f}}{{end}}.{{end}}</p>
{{if .Passos}}<ol>{{range .Passos}}<li style="--c:var(--{{cls .Severidade}})"><div class="qd">{{tp .Horario}} · {{.Fase}}</div><div class="oq">{{.Texto}}</div>{{if .Detalhe}}<div class="dt">{{.Detalhe}}</div>{{end}}</li>{{end}}</ol>{{end}}
{{if .SemData}}<h3>Indícios sem data conhecida</h3><ol>{{range .SemData}}<li style="--c:var(--{{cls .Severidade}})"><div class="qd">{{.Fase}}</div><div class="oq">{{.Texto}}</div>{{if .Detalhe}}<div class="dt">{{.Detalhe}}</div>{{end}}</li>{{end}}</ol>{{end}}
{{if .Lacunas}}<h3>O que esta história não diz</h3><ul class="ajuda">{{range .Lacunas}}<li>{{.}}</li>{{end}}</ul>{{end}}
<div class="duas">
<div><h3>O que fazer agora</h3><ul>{{range .FazerAgora}}<li>{{.}}</li>{{end}}</ul></div>
{{if .NaoFazer}}<div><h3>O que não fazer</h3><ul>{{range .NaoFazer}}<li>{{.}}</li>{{end}}</ul></div>{{end}}
</div>
</section>
{{end}}

<section>
  <div class="cont" id="filtros">
    {{range .Sevs}}<button data-sev="{{cls .}}" class="{{cls .}}" title="mostrar só os achados desta severidade"><b>{{cnt $.R.Contagem .}}</b>{{.}}</button>{{end}}
  </div>
  <details class="ajuda"><summary>Como ler este relatório</summary><ul>
    <li><b>Crítica:</b> indício forte de comprometimento. Isole o equipamento.</li>
    <li><b>Alta:</b> comportamento típico de ataque que precisa de explicação imediata.</li>
    <li><b>Média:</b> pode ser legítimo, mas merece verificação.</li>
    <li><b>Baixa e info:</b> contexto para o analista; também inclui itens que já existiam na linha de base.</li>
    <li>Cada achado traz o significado em linguagem simples, o que fazer, a técnica do MITRE ATT&amp;CK e o arquivo da coleta onde está a evidência.</li>
    <li>A análise é automática e serve à triagem. Ela não substitui a análise de um especialista nem prova, sozinha, a autoria de um ataque.</li>
  </ul></details>
</section>

{{if .R.Avisos}}<details class="card aviso"><summary><b>Avisos sobre a coleta ({{len .R.Avisos}})</b>: artefatos que falharam ou não puderam ser coletados</summary><ul>{{range .R.Avisos}}<li>{{.}}</li>{{end}}</ul></details>{{end}}

<section id="achados"><h2>Achados ({{len .R.Achados}})</h2>
{{if not .R.Achados}}<div class="card">Nenhum achado.</div>{{else}}<div class="filtros-ach" id="fa" hidden>
<input type="search" id="fa-busca" placeholder="Buscar nos achados (título, explicação, evidência, técnica)…">
<select id="fa-tec" data-attr="tec" aria-label="Técnica do ATT&amp;CK"><option value="">todas as técnicas</option></select>
<select id="fa-cat" data-attr="cat" aria-label="Categoria"><option value="">todas as categorias</option></select>
<select id="fa-ori" data-attr="ori" aria-label="Origem da regra"><option value="">todas as origens</option></select>
<button id="fa-abrir">abrir todos</button> <button id="fa-limpa" hidden>limpar filtros</button> <span class="ajuda" id="fa-cont"></span>
</div>{{end}}
{{range .R.Achados}}
<details class="achado" data-sev="{{cls .Severidade}}" data-tec="{{.Tecnica}}" data-cat="{{.Categoria}}" data-ori="{{origem .}}" style="--c:var(--{{cls .Severidade}})" {{if ge .Severidade 3}}open{{end}}>
  <summary><span class="sev">{{.Severidade}}</span><h3>{{.Titulo}}</h3>
    <span class="tag">{{if .NovoNaBase}}novo desde a linha de base{{if .Tecnica}} · {{end}}{{end}}{{if .NaLinhaBase}}já existia na linha de base{{if .Tecnica}} · {{end}}{{end}}{{if .Tecnica}}<a href="{{.URLTecnica}}" target="_blank" rel="noopener">{{.Tecnica}}</a>{{if .TecnicaNome}} {{.TecnicaNome}}{{end}}{{end}}{{if .Horario}} · {{tp .Horario}}{{end}}</span></summary>
  <div class="corpo">
    <div class="lbl">O que significa</div><div>{{.Explicacao}}</div>
    <div class="lbl">O que fazer</div><div>{{.Recomendacao}}</div>
    {{with .Sigma}}<div class="lbl">Regra de detecção</div><div class="ajuda">Sigma <code>{{.Arquivo}}</code> (id {{.ID}}, status {{.Status}}) · autor: {{.Autor}} · {{.Ocorrencias}} evento(s) · regra do SigmaHQ sob a <a href="https://github.com/SigmaHQ/Detection-Rule-License" target="_blank" rel="noopener">Detection Rule License 1.1</a>{{if .Tecnicas}} · ATT&amp;CK: {{range $i, $t := .Tecnicas}}{{if $i}}, {{end}}{{$t}}{{end}}{{end}}{{range .Referencias}}<br><a href="{{.}}" target="_blank" rel="noopener">{{.}}</a>{{end}}</div>{{end}}
    <div class="lbl">Evidências</div>
    {{range .Evidencias}}<pre><b>{{.Arquivo}}</b>
{{.Trecho}}</pre>{{end}}
    {{if .Horario}}<button class="na-linha" data-t="{{unix .Horario}}" hidden>ver o que aconteceu em volta, na linha do tempo</button>{{end}}
  </div>
</details>
{{end}}
</section>

{{if .R.Aceitos}}
<details class="card" id="aceitos"><summary><b>Achados aceitos pela equipe ({{len .R.Aceitos}})</b>: já investigados e considerados legítimos; não entram na nota de risco</summary>
<p class="ajuda">Vieram do arquivo de exceções informado na análise. Confira se o motivo ainda vale: uma exceção antiga pode esconder um ataque novo.</p>
<div class="tabela"><table><thead><tr><th>Severidade</th><th>Achado</th><th>Motivo</th><th>Quem decidiu</th><th>Validade</th></tr></thead><tbody>
{{range .R.Aceitos}}<tr><td><span class="sev {{cls .Achado.Severidade}}">{{.Achado.Severidade}}</span></td><td class="d">{{.Achado.Titulo}}<br><code>{{.Achado.Regra}}</code>{{range .Achado.Evidencias}}<br><span class="ajuda">{{.Arquivo}}: {{.Trecho}}</span>{{end}}</td><td>{{.Motivo}}</td><td>{{.Autor}}</td><td>{{if .Validade}}{{.Validade}}{{else}}sem validade{{end}}</td></tr>{{end}}
</tbody></table></div></details>
{{end}}
{{with .R.Reputacao}}
<details class="card" id="reputacao"><summary><b>Reputação de hashes ({{.Fonte}})</b>: {{.Consultados}} consultado(s) no serviço, {{.DoCache}} do cache, {{.Maliciosos}} apontado(s) como malicioso(s)</summary>
<p class="ajuda">Só os hashes (SHA-256) foram enviados ao serviço, nunca os arquivos. A consulta revela a terceiros que estes hashes foram vistos.{{if .Pulados}} {{.Pulados}} hash(es) ficaram sem consulta.{{end}}</p>
{{if .Respostas}}<div class="tabela"><table><thead><tr><th>SHA-256</th><th>Resultado</th></tr></thead><tbody>
{{range .Respostas}}<tr><td class="d"><code>{{.Hash}}</code></td><td>{{.Resumo}}</td></tr>{{end}}
</tbody></table></div>{{else}}<p>Nenhum dos hashes é conhecido do serviço.</p>{{end}}</details>
{{end}}

{{if .R.Mudancas}}
<section class="card longa" id="mudancas"><h2>O que mudou desde a linha de base ({{len .R.Mudancas}})</h2>
<p class="ajuda">Linha de base: {{.R.Base.Hostname}}, coletada em {{t .R.Base.Started}} UTC (caso {{.R.Base.CaseID}}). "Novo" é o que apareceu depois; "removido" é o que existia e sumiu.</p>
<input type="search" placeholder="Filtrar mudanças…" data-alvo="tmud">
<div class="tabela"><table id="tmud"><thead><tr><th>Peso</th><th>Categoria</th><th>Tipo</th><th>Item</th><th>Arquivo</th></tr></thead><tbody>
{{range .R.Mudancas}}<tr><td><span class="sev {{cls .Peso}}">{{.Peso}}</span></td><td>{{.Categoria}}</td><td>{{.Tipo}}</td><td class="d">{{.Item}}</td><td>{{.Arquivo}}</td></tr>{{end}}
</tbody></table></div></section>
{{end}}

{{if .R.Windows}}{{with .R.Windows.Alcance}}
<section class="card" id="alcance"><h2>{{if .Arquivos}}Alcance da cifragem{{else}}Possível nota de resgate{{end}}</h2>
<p class="ajuda">Medido no diário de alterações do NTFS ($UsnJrnl), que registra cada renomeação, criação e exclusão de arquivo. São indícios: o número conta só o que o diário ainda guarda e não inclui arquivo regravado sem mudar de nome, nem outras máquinas ou compartilhamentos de rede.</p>
<div class="grid">
{{if .Arquivos}}<div><span>Arquivos atingidos</span>{{.Arquivos}}, em {{.Pastas}} pasta(s)</div><div><span>Extensão nova</span><code>{{.Extensao}}</code></div>
{{end}}<div><span>Início (UTC)</span>{{t .Inicio}}{{if not .InicioNoDiario}} ou antes: o diário começa perto deste horário{{end}}</div><div><span>Fim (UTC)</span>{{t .Fim}} ({{.Duracao}})</div>
{{if .Usuarios}}<div style="grid-column:1/-1"><span>Perfis de usuário atingidos</span>{{range $i, $u := .Usuarios}}{{if $i}}, {{end}}{{$u}}{{end}}</div>
{{end}}{{if .Nota}}<div style="grid-column:1/-1"><span>Possível nota de resgate</span>{{.Nota}}, criada em {{.PastasComNota}} pasta(s); uma cópia: <code>{{.CaminhoNota}}</code></div>
{{end}}{{if .Tipos}}<div style="grid-column:1/-1"><span>Tipos de arquivo mais atingidos</span>{{range $i, $x := .Tipos}}{{if $i}}, {{end}}{{$x.Nome}} ({{$x.Arquivos}}){{end}}</div>
{{end}}<div style="grid-column:1/-1"><span>Recuperação</span>{{if $.R.SombrasApagadas}}Há indício de que as cópias de sombra foram apagadas (veja os achados); conte com os backups.{{else}}A análise não encontrou comando de apagamento das cópias de sombra. Verifique com <code>vssadmin list shadows</code> se ainda existem, antes de qualquer restauração.{{end}}</div>
</div>
{{if .PastasAtingidas}}<div class="tabela" style="margin-top:14px"><table><thead><tr><th>Pastas mais atingidas</th><th style="width:120px">Arquivos</th></tr></thead><tbody>
{{range .PastasAtingidas}}<tr><td class="d">{{.Nome}}</td><td>{{.Arquivos}}</td></tr>
{{end}}</tbody></table></div>{{end}}
<p class="ajuda">A lista completa dos arquivos está em usn.csv: filtre {{if .Extensao}}pela extensão {{.Extensao}}{{end}}{{if and .Extensao .Nota}} ou {{end}}{{if .Nota}}pelo nome da nota{{end}}.</p></section>
{{end}}{{end}}
{{with .R.Windows}}{{if .Execucoes}}
<section class="card longa" id="execucoes"><h2>Programas executados ou presentes ({{len .Execucoes}} registros)</h2>
<p class="ajuda">Reúne Prefetch, Amcache, Shimcache, BAM e UserAssist, lidos diretamente dos arquivos coletados{{if .Hives}} (hives: {{range $i, $h := .Hives}}{{if $i}}; {{end}}{{$h}}{{end}}){{end}}. O significado do horário muda conforme a fonte: veja a coluna "tipo". Shimcache e Amcache provam que o arquivo existiu, não necessariamente que rodou.{{if gt (len .Execucoes) 3000}} Aqui aparecem os 3.000 mais recentes; a lista completa está em execucoes.csv.{{end}}</p>
<input type="search" placeholder="Filtrar (ex.: temp, psexec, nome do usuário)…" data-alvo="texec">
<div class="tabela"><table id="texec"><thead><tr><th style="width:150px">Horário (UTC)</th><th>Tipo</th><th>Fonte</th><th>Caminho</th><th>Execuções</th><th>Usuário</th><th>Detalhe</th></tr></thead><tbody>
{{range $i, $x := .Execucoes}}{{if lt $i 3000}}<tr><td>{{t $x.Horario}}</td><td>{{$x.TipoHorario}}</td><td>{{$x.Fonte}}</td><td class="d">{{$x.Caminho}}</td><td>{{if $x.Execucoes}}{{$x.Execucoes}}{{end}}</td><td>{{$x.Usuario}}</td><td class="d">{{$x.Detalhe}}{{if $x.SHA1}} sha1 {{$x.SHA1}}{{end}}</td></tr>{{end}}{{end}}
</tbody></table></div></section>
{{end}}{{with .Rede}}
<section class="card" id="rede"><h2>Uso de rede por programa (SRUM)</h2>
<p class="ajuda">O Windows anota, mais ou menos de hora em hora, quanto cada programa enviou e recebeu pela rede. Entre {{t .Inicio}} e {{t .Fim}} UTC há {{.Amostras}} amostra(s) de {{.Total}} programa(s) e serviço(s): {{.EnviadosLegivel}} enviados e {{.RecebidosLegivel}} recebidos no total. A tabela mostra quem mais enviou; todas as amostras estão em uso_de_rede.csv. O registro diz quanto saiu e por qual programa, não para onde nem o quê.{{if .Sujo}} O banco não estava fechado quando foi copiado: a última hora antes da coleta pode faltar.{{end}}</p>
<div class="tabela"><table><thead><tr><th>Programa</th><th style="width:110px">Enviado</th><th style="width:110px">Recebido</th><th style="width:150px">Maior envio numa amostra</th><th style="width:150px">Primeira amostra (UTC)</th><th style="width:150px">Última (UTC)</th></tr></thead><tbody>
{{range .Programas}}<tr><td class="d">{{.Programa}}{{if .PastaSuspeita}} <b>(pasta temporária ou pública)</b>{{end}}{{if ne .Tipo "programa"}}<br><small>{{.Tipo}}</small>{{end}}</td><td>{{.EnviadosLegivel}}</td><td>{{.RecebidosLegivel}}</td><td>{{.MaiorEnvioLegivel}}<br><small>{{t .QuandoMaior}}</small></td><td>{{t .Primeiro}}</td><td>{{t .Ultimo}}</td></tr>
{{end}}</tbody></table></div></section>
{{end}}{{if .USB}}
<section class="card" id="usb"><h2>Dispositivos de armazenamento USB ({{len .USB}})</h2>
<p class="ajuda">Dispositivos já conectados, segundo o registro (USBSTOR). Útil para avaliar vazamento de dados por mídia removível.</p>
<div class="tabela"><table><thead><tr><th>Dispositivo</th><th>Serial</th><th>Primeira conexão (UTC)</th><th>Última conexão (UTC)</th><th>Última remoção (UTC)</th></tr></thead><tbody>
{{range .USB}}<tr><td class="d">{{if .Nome}}{{.Nome}}{{else}}{{.Dispositivo}}{{end}}</td><td>{{.Serial}}</td><td>{{t .Primeira}}</td><td>{{t .Ultima}}</td><td>{{t .Remocao}}</td></tr>{{end}}
</tbody></table></div></section>
{{end}}{{if .Recentes}}
<section class="card longa" id="recentes"><h2>Arquivos e pastas abertos pelos usuários ({{len .Recentes}})</h2>
<p class="ajuda">Vem dos atalhos da pasta Recent e das Jump Lists (as listas de recentes e fixados de cada aplicativo). Cada linha prova que o destino foi aberto naquela conta; a data e o tamanho do destino são os do momento em que o atalho foi gravado. Unidades removíveis e de rede ajudam a avaliar cópia de dados para fora da máquina.{{if gt (len .Recentes) 2000}} Aqui aparecem os 2.000 mais recentes; a lista completa está em arquivos_recentes.csv.{{end}}</p>
<input type="search" data-alvo="trecentes" placeholder="Filtrar (ex.: nome do arquivo, usuário, removível)…">
<div class="tabela"><table id="trecentes"><thead><tr><th style="width:150px">Último uso (UTC)</th><th>Fonte</th><th>Usuário</th><th>Destino</th><th>Unidade</th><th>Modificação do destino</th><th>Detalhe</th></tr></thead><tbody>
{{range $i, $x := .Recentes}}{{if lt $i 2000}}<tr><td>{{t $x.Horario}}</td><td>{{$x.Fonte}}{{if $x.Aplicativo}}<br><small>{{$x.Aplicativo}}</small>{{end}}</td><td>{{$x.Usuario}}</td><td class="d">{{$x.Destino}}{{if $x.Argumentos}} {{$x.Argumentos}}{{end}}</td><td>{{$x.TipoUnidade}}{{if $x.SerieVolume}} {{$x.SerieVolume}}{{end}}</td><td>{{t $x.ModificacaoAlvo}}</td><td class="d">{{if $x.Aberturas}}{{$x.Aberturas}} abertura(s) {{end}}{{if $x.Fixado}}fixado {{end}}{{if $x.Maquina}}máquina {{$x.Maquina}}{{end}}</td></tr>{{end}}{{end}}
</tbody></table></div></section>
{{end}}{{range .USN}}
<section class="card"><h2>Diário de alterações do NTFS ($UsnJrnl)</h2>
<p class="ajuda">{{.Registros}} registros entre {{t .Inicio}} e {{t .Fim}} UTC: {{.Criados}} criações, {{.Apagados}} exclusões e {{.Renomeados}} renomeações de arquivos e pastas. {{if .ComMFT}}Os caminhos foram reconstruídos com a $MFT da coleta.{{else}}A coleta não tem a $MFT; os caminhos vêm só do próprio diário.{{end}}{{if .SemCaminho}} {{.SemCaminho}} mudança(s) ficaram sem caminho completo (começam com ?\).{{end}} A lista completa está em usn.csv; a linha do tempo abaixo mostra as mudanças em programas, scripts, pacotes compactados e imagens de disco.{{if .Descartadas}} As {{.Descartadas}} mudanças mais antigas foram descartadas.{{end}}</p></section>
{{end}}{{end}}

{{with .R.Memoria}}<section class="card" id="memoria"><h2>Memória RAM (experimental)</h2>
{{if eq .Sistema "windows"}}<p class="ajuda">Lista de processos lida das estruturas do kernel, dentro da imagem de memória, comparada com uma varredura da memória física (que acha processo tirado da lista) e com a listagem que a coleta pediu ao Windows. {{.Kernel}}. A proteção das regiões é a da reserva: mudança posterior de proteção não aparece. A leitura é experimental: use o Volatility para confirmar o que aparecer aqui. Todos os processos estão no <code>memoria_processos.csv</code>.</p>
<div class="grid"><div><span>Processos na lista do kernel</span>{{.Total}}</div><div><span>Ativos fora da lista do kernel</span>{{.ForaDaLista}}</div><div><span>Na memória e fora da listagem da coleta</span>{{.ForaDaColeta}}</div><div><span>Já terminados, ainda na memória</span>{{.Encerrados}}</div><div><span>Com memória privada de escrita e execução</span>{{.ComRWX}}</div>{{if .TotalModulos}}<div><span>Módulos do kernel</span>{{.TotalModulos}} ({{.ModulosEscondidos}} escondido(s))</div><div><span>Módulos fora da relação da coleta</span>{{.ModulosForaDaColeta}}</div>{{end}}</div>
{{if .TotalModulos}}<p class="ajuda">Os módulos do kernel (o kernel, a HAL e os drivers) foram lidos da lista de módulos carregados e procurados também por uma varredura da memória física: módulo que continua carregado e está fora da lista se escondeu. Detalhe em <code>memoria_modulos.csv</code>.</p>{{end}}
{{else}}<p class="ajuda">Lista de processos lida das estruturas do kernel, dentro da imagem de memória, e comparada com a que a coleta fez por /proc. Kernel: {{.Kernel}}. A leitura é experimental: use o Volatility para confirmar o que aparecer aqui. Todos os processos estão no <code>memoria_processos.csv</code>.</p>
<div class="grid"><div><span>Processos na memória</span>{{.Total}} ({{.DoKernel}} do kernel)</div><div><span>Fora da lista da coleta</span>{{.ForaDaLista}}</div><div><span>Com memória anônima de escrita e execução</span>{{.ComRWX}}</div>{{if .TotalModulos}}<div><span>Módulos do kernel</span>{{.TotalModulos}} ({{.ModulosEscondidos}} escondido(s))</div>{{end}}{{if .TotalSoquetes}}<div><span>Soquetes abertos</span>{{.TotalSoquetes}}</div><div><span>Portas em escuta fora da listagem</span>{{.EscutasForaDaColeta}}</div>{{end}}</div>
{{if or .TotalModulos .TotalSoquetes}}<p class="ajuda">Os módulos do kernel foram lidos por dois caminhos (a lista que o <code>lsmod</code> mostra e os registros de <code>/sys/module</code>): quem está só no segundo se escondeu. Os soquetes vêm da tabela de arquivos de cada processo. Detalhe em <code>memoria_modulos.csv</code> e <code>memoria_soquetes.csv</code>.</p>{{end}}
{{end}}{{if .Regioes}}<p class="ajuda">{{len .Regioes}} região(ões) de memória suspeita(s) foram copiadas da imagem para a pasta <code>memoria_regioes</code> da análise (lista e SHA-256 em <code>memoria_regioes.csv</code>). O conteúdo pode ser malicioso: não execute, e abra só em ambiente isolado.</p>{{end}}</section>
{{end}}{{with .R.Linux}}<section class="card" id="linux"><h2>Sessões, auditoria e contêineres</h2>
<p class="ajuda">Lido dos registros binários de sessão (wtmp e btmp), do log do auditd e do inventário dos contêineres (Docker, Podman e o runtime do Kubernetes).{{with .K8s}} Nó de Kubernetes: {{.PodsEstaticos}} manifesto(s) de pod estático{{if .AuditoriaPresente}}, {{.EventosAuditoria}} evento(s) no log de auditoria do servidor da API e {{.ExecucoesEmPod}} execução(ões) de comando em pod{{else}}; o log de auditoria do servidor da API não veio na coleta (não está ligado ou fica em outro nó), então criação de pod, execução em pod, vínculos de papel e leitura de segredos não puderam ser examinados{{end}}.{{end}}{{if .CamadasGravaveis}} A camada gravável de {{.CamadasGravaveis}} contêiner(es) foi listada ({{.ArquivosNasCamadas}} arquivo(s) criados ou alterados depois da imagem, em conteineres/camadas.jsonl).{{end}} {{.Logins}} login(s) e {{.LoginsFalhos}} tentativa(s) com falha estão em sessoes.csv{{if .Execucoes}}; {{len .Execucoes}} execução(ões) de programa registradas pelo auditd estão em auditd_execucoes.csv{{end}}. Os logins e os comandos suspeitos também entram na linha do tempo.{{if .TemBodyfile}} A coleta traz o arquivo arquivos/bodyfile.txt, com as datas dos arquivos de sistema no formato do Sleuth Kit: <code>mactime -b bodyfile.txt -d</code> gera a linha do tempo do sistema de arquivos.{{end}}</p>
{{if .Conteineres}}<div class="tabela"><table><thead><tr><th style="width:150px">Criado (UTC)</th><th>Contêiner</th><th>Imagem</th><th>Comando</th><th>Estado</th><th>Pastas da máquina montadas</th><th>Observações</th></tr></thead><tbody>
{{range .Conteineres}}<tr><td>{{t .Criado}}</td><td>{{if .Pod}}{{.EspacoK8s}}/{{.Pod}}/{{end}}{{.Nome}}<br><small>{{.ID}}{{if .Origem}} · {{.Origem}}{{end}}</small></td><td class="d">{{.Imagem}}</td><td class="d">{{.Comando}}</td><td>{{.Estado}}</td><td class="d">{{range .Montagens}}{{.}}<br>{{end}}</td><td>{{if .Privilegiado}}<b>privilegiado</b> {{end}}{{if eq .Rede "host"}}rede da máquina {{end}}{{if eq .PID "host"}}processos da máquina {{end}}{{range .Capacidades}}{{.}} {{end}}</td></tr>{{end}}
</tbody></table></div>{{end}}</section>
{{end}}
{{with .R.Navegadores}}<section class="card longa" id="downloads"><h2>Navegadores: {{.Downloads}} download(s) e {{.Visitas}} visita(s)</h2>
<p class="ajuda">Lido do histórico de {{len .Bancos}} perfil(is) de navegador (Chrome, Edge e derivados do Chromium; Firefox). O hash SHA-256 só existe nos navegadores baseados no Chromium. As visitas estão em navegacao.csv e, as mais recentes, na linha do tempo.</p>
{{if $.R.Downloads}}<input type="search" data-alvo="tdown" placeholder="Filtrar downloads (ex.: .exe, nome do site, usuário)…">
<div class="tabela"><table id="tdown"><thead><tr><th style="width:150px">Início (UTC)</th><th>Navegador</th><th>Usuário</th><th>URL</th><th>Arquivo gravado</th><th>Tamanho</th><th>Estado</th></tr></thead><tbody>
{{range $i, $x := $.R.Downloads}}{{if lt $i 2000}}<tr><td>{{t $x.Horario}}</td><td>{{$x.Navegador}}</td><td>{{$x.Usuario}}</td><td class="d">{{$x.URL}}</td><td class="d">{{$x.Destino}}{{if $x.SHA256}}<br><small>sha256 {{$x.SHA256}}</small>{{end}}</td><td>{{$x.Bytes}}</td><td>{{$x.Estado}}{{if $x.Sinalizado}}<br><b>{{$x.Sinalizado}}</b>{{end}}</td></tr>{{end}}{{end}}
</tbody></table></div>{{end}}</section>
{{end}}
<section class="card longa" id="linha"><h2>Linha do tempo (<span id="lt-total">{{len .Eventos}}</span> eventos)</h2>
<p class="ajuda">Horários em UTC. Reúne processos, eventos do sistema, execuções (Prefetch, BAM, UserAssist, Amcache), detecções Sigma, dispositivos USB, arquivos abertos (atalhos e Jump Lists), criações e exclusões do diário USN, navegação e downloads, arquivos e achados. O gráfico mostra a quantidade de eventos por período (em laranja, os destaques). Clique numa barra para ver só aquele período; com Shift, clique em outra para pegar o intervalo entre as duas; "aproximar" redesenha o gráfico só com o período escolhido.{{if .Cortados}} {{.Cortados}} eventos mais antigos foram omitidos aqui; a lista completa está em linha_do_tempo.csv.{{end}}</p>
<div id="lt-hist" class="hist" title="clique para filtrar o período"></div><div class="eixo"><span id="lt-ini"></span><span id="lt-per"></span><span id="lt-fim"></span></div>
<div class="chips" id="lt-fontes"></div>
<input type="search" id="lt-busca" placeholder="Filtrar linha do tempo (ex.: powershell, 4625, mimikatz, nome do usuário)…">
<label class="ajuda"><input type="checkbox" id="sodest"> só destaques</label> <button id="lt-zoom" style="display:none">aproximar</button> <button id="lt-limpa" style="display:none">limpar período</button> <button id="lt-fontes-tg">marcar ou desmarcar todas as fontes</button> <span class="ajuda" id="lt-cont"></span>
<div class="tabela"><table id="tlinha"><thead><tr><th style="width:12px"></th><th style="width:150px">Horário (UTC)</th><th>Fonte</th><th>Tipo</th><th>Descrição</th></tr></thead><tbody></tbody></table></div>
<button id="lt-mais" style="display:none;margin-top:8px">mostrar mais</button>
<noscript><p>Ative o JavaScript para navegar pela linha do tempo, ou abra linha_do_tempo.csv.</p></noscript>
<script type="application/json" id="lt-dados">{{.EventosJSON}}</script>
</section>

<section class="card" id="coleta"><h2>Dados da coleta</h2><div class="grid">
<div><span>Caso</span>{{.M.CaseID}}</div><div><span>Responsável</span>{{.M.Examiner}}</div>
<div><span>Equipamento</span>{{.M.Hostname}} ({{.M.OS}}/{{.M.Arch}})</div><div><span>Executado como</span>{{.M.RunAsUser}}{{if .M.Privileged}} (administrador){{end}}</div>
<div><span>Perfil</span>{{.M.Profile}}</div><div><span>Duração</span>{{dur .M.Started .M.Finished}}</div>
<div><span>Ferramenta da coleta</span>{{.M.Tool}} {{.M.Version}}</div><div><span>Pacote analisado</span>{{.R.Arquivo}}</div>
<div style="grid-column:1/-1"><span>SHA-256 da ferramenta</span><code>{{.M.ToolSHA256}}</code></div>
</div>
{{if .M.ProfileQuestions}}<div class="lbl">Perguntas que o perfil {{.M.Profile}} se propõe a responder</div>
<p class="ajuda">{{.M.ProfileDescription}}. Artefatos fora do perfil não foram coletados e aparecem como "ignorado" no manifesto.</p>
<ul>{{range .M.ProfileQuestions}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{if .R.Divergencias}}<div class="lbl">Divergências de integridade</div><pre>{{range .R.Divergencias}}{{.}}
{{end}}</pre>{{end}}
</section>
</main>
<div class="escala"></div>
<footer>Gerado por {{.R.Ferramenta}} em {{t .R.GeradoEm}} UTC · Análise automática para triagem; confirme os achados antes de tomar decisões definitivas.</footer>
<script>
(function(){
  var $=function(id){return document.getElementById(id)};
  function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')}
  function filtra(inp){var q=inp.value.toLowerCase(),t=$(inp.dataset.alvo);
    t.querySelectorAll('tbody tr').forEach(function(tr){tr.style.display=(!q||tr.textContent.toLowerCase().indexOf(q)>=0)?'':'none'})}
  document.querySelectorAll('input[type=search][data-alvo]').forEach(function(i){i.oninput=function(){filtra(i)}});

  // ---- achados: severidade, técnica, categoria, origem e busca ----
  var ach=[].slice.call(document.querySelectorAll('details.achado')),sev={},fa=$('fa');
  if(fa){fa.hidden=false;
    var texto=ach.map(function(d){return d.textContent.toLowerCase()}),sels=[].slice.call(fa.querySelectorAll('select'));
    sels.forEach(function(s){var n={};ach.forEach(function(d){var v=d.dataset[s.dataset.attr];if(v)n[v]=(n[v]||0)+1});
      Object.keys(n).sort().forEach(function(v){var o=document.createElement('option');o.value=v;
        var nome=s.dataset.attr==='tec'?(ach.filter(function(d){return d.dataset.tec===v})[0].querySelector('.tag a')||{}).nextSibling:null;
        o.textContent=v.replace(/_/g,' ')+(nome&&nome.textContent?nome.textContent.split(' · ')[0]:'')+' ('+n[v]+')';s.appendChild(o)});
      if(s.options.length<3)s.disabled=true;s.onchange=aplica});
    var tm;$('fa-busca').oninput=function(){clearTimeout(tm);tm=setTimeout(aplica,120)};
    $('fa-abrir').onclick=function(){var abrir=this.textContent==='abrir todos';
      ach.forEach(function(d){if(d.style.display!=='none')d.open=abrir});this.textContent=abrir?'fechar todos':'abrir todos'};
    $('fa-limpa').onclick=function(){$('fa-busca').value='';sels.forEach(function(s){s.value=''});sev={};
      document.querySelectorAll('#filtros button').forEach(function(b){b.classList.remove('on')});aplica()};
    function aplica(){var q=$('fa-busca').value.trim().toLowerCase(),algum=Object.keys(sev).some(function(k){return sev[k]}),n=0,
        filtrado=!!q||algum||sels.some(function(s){return s.value});
      ach.forEach(function(d,i){var ok=(!algum||sev[d.dataset.sev])&&(!q||texto[i].indexOf(q)>=0)&&
          sels.every(function(s){return !s.value||d.dataset[s.dataset.attr]===s.value});
        d.style.display=ok?'':'none';if(ok){n++;if(q)d.open=true}});
      $('fa-cont').textContent=filtrado?n+' de '+ach.length+' achado(s)':'';$('fa-limpa').hidden=!filtrado}
    document.querySelectorAll('#filtros button').forEach(function(b){b.onclick=function(){
      var s=b.dataset.sev;sev[s]=!sev[s];b.classList.toggle('on',sev[s]);aplica()}});
  }

  // ---- linha do tempo: dados compactos, filtrados e desenhados em blocos ----
  var bruto=JSON.parse(($('lt-dados')||{}).textContent||'{}'),ev=bruto.e||[];if(!ev.length)return;
  var F=bruto.f,TI=bruto.ti,A=bruto.a,N=bruto.n,BLOCO=500;
  var cores={'crítica':'var(--critica)','alta':'var(--alta)','média':'var(--media)','baixa':'var(--baixa)','info':'var(--info)'};
  var ini=ev[0][0],fim=ini;ev.forEach(function(e){if(e[0]<ini)ini=e[0];if(e[0]>fim)fim=e[0]});
  var H=3600,D=24*H,jIni=ini,jFim=fim,passo,nb,ativas=F.map(function(){return true}),per=null,q='',so=false,lim=BLOCO,baixas=null;
  function escala(){var span=Math.max(jFim-jIni,1),ps=[60,300,900,H,6*H,D,7*D];passo=0;
    ps.forEach(function(v){if(!passo&&span/v<=240)passo=v});if(!passo)passo=Math.ceil(span/239);nb=Math.floor(span/passo)+1}
  function hora(t){var d=new Date(t*1000).toISOString();return d.slice(0,10)+' '+d.slice(11,19)}
  function fmt(t){return hora(t).slice(0,passo<D?16:10)}
  function busca(i){if(!baixas)baixas=new Array(ev.length);var s=baixas[i];
    if(s===undefined){var e=ev[i];s=baixas[i]=(hora(e[0])+' '+F[e[1]]+' '+TI[e[2]]+' '+e[3]+' '+(e[4]?A[e[4]-1]:'')).toLowerCase()}return s}
  function passa(e,i,semPer){if(!ativas[e[1]])return false;if(so&&!e[6])return false;
    if(e[0]<jIni||e[0]>jFim)return false;if(!semPer&&per&&(e[0]<per[0]||e[0]>=per[1]))return false;
    return !q||busca(i).indexOf(q)>=0}
  var chips=[];F.map(function(f,i){return i}).sort(function(a,b){return F[a]<F[b]?-1:1}).forEach(function(i){
    var n=0;ev.forEach(function(e){if(e[1]===i)n++});var l=document.createElement('label');
    l.innerHTML='<input type="checkbox" checked>'+esc(F[i])+' ('+n+')';chips.push(l.firstChild);
    l.firstChild.onchange=function(){ativas[i]=this.checked;lim=BLOCO;desenha()};l.firstChild.dataset.i=i;$('lt-fontes').appendChild(l)});
  $('lt-fontes-tg').onclick=function(){var todas=ativas.every(function(v){return v});
    chips.forEach(function(c){c.checked=!todas;ativas[c.dataset.i]=!todas});lim=BLOCO;desenha()};
  function hist(){var tot=new Array(nb).fill(0),dst=new Array(nb).fill(0),mx=1;
    ev.forEach(function(e,i){if(!passa(e,i,true))return;var b=Math.floor((e[0]-jIni)/passo);tot[b]++;if(e[6])dst[b]++;});
    tot.forEach(function(v){if(v>mx)mx=v});var h=$('lt-hist');h.innerHTML='';
    tot.forEach(function(v,b){var d=document.createElement('div'),a=jIni+b*passo;d.style.height=(v?Math.max(3,90*v/mx):0)+'px';
      d.title=fmt(a)+': '+v+' evento(s)'+(dst[b]?', '+dst[b]+' destaque(s)':'');if(dst[b]){var k=document.createElement('i');k.style.height=(100*dst[b]/v)+'%';d.appendChild(k)}
      if(per&&a<per[1]&&a+passo>per[0])d.className='sel';
      d.onclick=function(x){per=(x.shiftKey&&per)?[Math.min(per[0],a),Math.max(per[1],a+passo)]:[a,a+passo];lim=BLOCO;desenha()};h.appendChild(d)});
    $('lt-ini').textContent=fmt(jIni);$('lt-fim').textContent=fmt(jFim);
    $('lt-per').textContent=per?('período: '+hora(per[0]).slice(0,16)+' a '+hora(per[1]).slice(0,16)):'';
    $('lt-zoom').style.display=per&&nb>1?'':'none';$('lt-limpa').style.display=per||jIni!==ini||jFim!==fim?'':'none'}
  function marca(s){s=esc(s);if(!q)return s;var p=s.toLowerCase().indexOf(esc(q));
    return p<0?s:s.slice(0,p)+'<mark>'+s.slice(p,p+esc(q).length)+'</mark>'+s.slice(p+esc(q).length)}
  function desenha(){hist();var html=[],n=0,m=0;
    for(var i=0;i<ev.length;i++){var e=ev[i];if(!passa(e,i))continue;m++;if(n>=lim)continue;n++;
      var nv=e[5]?N[e[5]-1]:'',c=nv?'<span style="background:'+(cores[nv]||'var(--info)')+'" title="'+esc(nv)+'"></span>':'';
      html.push('<tr'+(e[6]?' class="dest"':'')+'><td class="n">'+c+'</td><td>'+hora(e[0])+'</td><td>'+esc(F[e[1]])+'</td><td>'+esc(TI[e[2]])+'</td><td class="d">'+marca(e[3])+(e[4]?'<br><small style="color:var(--mut)">'+esc(A[e[4]-1])+'</small>':'')+'</td></tr>')}
    document.querySelector('#tlinha tbody').innerHTML=html.join('');
    $('lt-cont').textContent=m+' de '+ev.length+' evento(s) no filtro'+(m>n?', mostrando os primeiros '+n:'');
    $('lt-mais').style.display=m>n?'':'none';$('lt-mais').textContent='mostrar mais '+Math.min(1000,m-n)}
  var tmr;$('lt-busca').oninput=function(){var v=this.value.trim().toLowerCase();clearTimeout(tmr);tmr=setTimeout(function(){q=v;lim=BLOCO;desenha()},ev.length>50000?300:150)};
  $('sodest').onchange=function(){so=this.checked;lim=BLOCO;desenha()};
  $('lt-zoom').onclick=function(){jIni=per[0];jFim=Math.min(per[1]-1,fim);per=null;escala();lim=BLOCO;desenha()};
  $('lt-limpa').onclick=function(){per=null;jIni=ini;jFim=fim;escala();lim=BLOCO;desenha()};
  $('lt-mais').onclick=function(){lim+=1000;desenha()};
  document.querySelectorAll('button.na-linha').forEach(function(b){var t=+b.dataset.t;if(t<ini||t>fim)return;b.hidden=false;
    b.onclick=function(){jIni=ini;jFim=fim;escala();per=[t-900,t+900];lim=BLOCO;desenha();$('linha').scrollIntoView()}});
  escala();desenha();
})();
</script>
</body></html>`
