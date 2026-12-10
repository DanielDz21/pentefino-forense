package analysis

import (
	"encoding/json"
	"html/template"
	"io"
	"time"
)

const limiteEventosHTML = 20000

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
		sortEventos(ev)
	}
	type evJS struct {
		T  string `json:"t"`
		F  string `json:"f"`
		Ti string `json:"ti"`
		D  string `json:"d"`
		A  string `json:"a,omitempty"`
		N  string `json:"n,omitempty"`
		X  bool   `json:"x,omitempty"`
	}
	lista := make([]evJS, 0, len(ev))
	for _, e := range ev {
		lista = append(lista, evJS{e.Horario.UTC().Format("2006-01-02 15:04:05"), e.Fonte, e.Tipo, e.Descricao, e.Arquivo, e.Nivel, e.Destaque})
	}
	js, err := json.Marshal(lista) // json.Marshal já escapa <, > e &
	if err != nil {
		return err
	}
	dados := map[string]any{
		"R": r, "M": r.Coleta, "Eventos": ev, "Cortados": cortados, "EventosJSON": template.JS(js),
		"Sevs": []Severidade{Critica, Alta, Media, Baixa, Info},
	}
	return tpl.Execute(w, dados)
}

func sortEventos(ev []Evento) {
	for i := 1; i < len(ev); i++ {
		for j := i; j > 0 && ev[j].Horario.Before(ev[j-1].Horario); j-- {
			ev[j], ev[j-1] = ev[j-1], ev[j]
		}
	}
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
	"dur": func(a, b time.Time) string { return b.Sub(a).Round(time.Second).String() },
	"cnt": func(m map[string]int, s Severidade) int { return m[s.String()] },
	"faixaCls": func(f string) string {
		return map[string]string{"crítico": "critica", "alto": "alta", "moderado": "media", "baixo": "ok"}[f]
	},
}).Parse(htmlTpl))

const htmlTpl = `<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Relatório de triagem: {{.M.Hostname}} · caso {{.M.CaseID}}</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--tx:#1d2330;--mut:#5b6474;--bd:#e2e5ea;--critica:#b4231b;--alta:#d9622b;--media:#c99a06;--baixa:#3a7bd5;--info:#6b7685;--ok:#1e8e4e}
@media (prefers-color-scheme:dark){:root{--bg:#12151b;--card:#1b2029;--tx:#e6e9ee;--mut:#9aa3b2;--bd:#2b3240}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--tx)}
header{background:#14213d;color:#fff;padding:28px 32px}header h1{margin:0 0 4px;font-size:24px}header p{margin:0;opacity:.85}
main{max-width:1180px;margin:0 auto;padding:24px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:18px 20px;margin:0 0 18px}
h2{font-size:19px;margin:0 0 12px}h3{font-size:16px;margin:0}
.veredito{border-left:6px solid var(--n);font-size:17px}.veredito b{color:var(--n)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:8px 24px}.grid div span{display:block;color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.cont{display:flex;gap:10px;flex-wrap:wrap}.cont button{border:1px solid var(--bd);background:var(--card);color:var(--tx);border-radius:8px;padding:10px 16px;cursor:pointer;font-size:14px;min-width:110px;text-align:left}
.cont button b{display:block;font-size:24px}.cont button.on{outline:2px solid var(--tx)}
.sev{display:inline-block;border-radius:5px;padding:1px 8px;font-size:12px;font-weight:600;color:#fff;text-transform:uppercase;letter-spacing:.03em;margin-right:8px}
.critica{background:var(--critica)}.alta{background:var(--alta)}.media{background:var(--media)}.baixa{background:var(--baixa)}.info{background:var(--info)}
details.achado{border:1px solid var(--bd);border-left:5px solid var(--c);border-radius:8px;margin:0 0 10px;background:var(--card)}
details.achado summary{padding:12px 14px;cursor:pointer;list-style:none;display:flex;align-items:center;flex-wrap:wrap;gap:4px}
details.achado summary::-webkit-details-marker{display:none}
details.achado .corpo{padding:0 16px 14px}.tag{font-size:12px;color:var(--mut);margin-left:auto}
.tag a{color:inherit}.lbl{font-weight:600;font-size:13px;color:var(--mut);margin:10px 0 2px}
pre{background:rgba(127,127,127,.1);border-radius:6px;padding:8px 10px;white-space:pre-wrap;word-break:break-all;font-size:12.5px;margin:4px 0}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--bd);vertical-align:top}
th{position:sticky;top:0;background:var(--card)}td.d{word-break:break-word}tr.dest td{background:rgba(217,98,43,.12)}
.tabela{max-height:640px;overflow:auto;border:1px solid var(--bd);border-radius:8px}
input[type=search]{width:100%;padding:9px 12px;border:1px solid var(--bd);border-radius:8px;background:var(--card);color:var(--tx);margin:0 0 10px;font-size:14px}
.risco{display:flex;gap:16px;align-items:center;margin:10px 0}.nota{border:3px solid var(--n);border-radius:12px;padding:6px 14px;text-align:center;min-width:86px}
.nota b{display:block;font-size:30px;color:var(--n);line-height:1.1}.nota span{font-size:12px;color:var(--mut)}
.hist{display:flex;align-items:flex-end;gap:1px;height:90px;border-bottom:1px solid var(--bd);margin:6px 0 2px;cursor:crosshair}
.hist div{flex:1;background:var(--info);opacity:.55;min-width:2px;position:relative}.hist div i{position:absolute;left:0;right:0;bottom:0;background:var(--alta)}
.hist div:hover{opacity:1}.hist div.sel{opacity:1;outline:1px solid var(--tx)}
.eixo{display:flex;justify-content:space-between;font-size:11px;color:var(--mut)}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0}.chips label{border:1px solid var(--bd);border-radius:14px;padding:2px 10px;font-size:12.5px;cursor:pointer}
.chips input{margin:0 4px 0 0}td.n span{display:inline-block;width:10px;height:10px;border-radius:50%}
.aviso{border-left:6px solid var(--media)}.ok{color:var(--ok);font-weight:600}.nok{color:var(--critica);font-weight:600}
.ajuda{color:var(--mut);font-size:14px}.ajuda li{margin:2px 0}nav a{color:#fff;margin-right:16px;font-size:14px}
footer{color:var(--mut);font-size:12px;text-align:center;padding:20px}
@media print{.cont,input,nav{display:none}details{page-break-inside:avoid}details.achado:not([open]) .corpo{display:block}.tabela{max-height:none}}
</style></head><body>
<header>
  <h1>Relatório de triagem forense</h1>
  <p>{{.M.Hostname}} · {{.M.OS}}/{{.M.Arch}} · caso <b>{{.M.CaseID}}</b> · coleta de {{t .M.Started}} UTC</p>
  <nav style="margin-top:12px"><a href="#achados">Achados</a>{{if .R.Mudancas}}<a href="#mudancas">O que mudou</a>{{end}}{{if .R.Windows}}{{if .R.Windows.Execucoes}}<a href="#execucoes">Programas executados</a>{{end}}{{if .R.Windows.USB}}<a href="#usb">USB</a>{{end}}{{if .R.Windows.Recentes}}<a href="#recentes">Arquivos abertos</a>{{end}}{{end}}{{if .R.Linux}}<a href="#linux">Sessões e contêineres</a>{{end}}{{if .R.Downloads}}<a href="#downloads">Downloads</a>{{end}}<a href="#linha">Linha do tempo</a><a href="#coleta">Coleta</a><a href="comunicado_anpd_rascunho.html">Rascunho ANPD</a></nav>
</header>
<main>
<section class="card veredito" style="--n:var(--{{cls .R.Nivel}})">
  <h2>Conclusão da triagem</h2>
  <p><b>{{.R.Veredito}}</b></p>
  <p class="ajuda">Integridade da coleta: {{if .R.Integro}}<span class="ok">íntegra, todos os hashes conferem</span>{{else}}<span class="nok">DIVERGENTE</span>{{end}}{{if .R.ArquivoBase}} · comparada com a linha de base <b>{{.R.ArquivoBase}}</b>{{end}}{{if .R.TotalIOCs}} · {{.R.TotalIOCs}} indicadores (IOCs) verificados{{end}}</p>
  <div class="risco"><div class="nota" style="--n:var(--{{faixaCls .R.Risco.Faixa}})"><b>{{.R.Risco.Pontuacao}}</b><span>de 100</span></div>
  <div><b>Risco {{.R.Risco.Faixa}}</b><div class="ajuda">Como a nota foi calculada: {{range $i, $c := .R.Risco.Componentes}}{{if $i}}; {{end}}{{$c}}{{end}}.{{if .R.Risco.Taticas}} Categorias: {{range $i, $c := .R.Risco.Taticas}}{{if $i}}, {{end}}{{$c}}{{end}}.{{end}} A nota serve para priorizar máquinas; não é probabilidade.</div></div></div>
  {{with .R.Sigma}}<p class="ajuda">Logs de eventos: {{.Eventos}} eventos de {{len .Arquivos}} arquivo(s) EVTX avaliados por {{.Regras}} regras Sigma ({{.Pacote}}){{if .Corrompidos}}; {{.Corrompidos}} registros corrompidos ignorados{{end}}; {{.Deteccoes}} evento(s) detectado(s).</p>{{end}}
</section>

<section class="card">
  <div class="cont" id="filtros">
    {{range .Sevs}}<button data-sev="{{cls .}}" style="border-left:5px solid var(--{{cls .}})"><b>{{cnt $.R.Contagem .}}</b>{{.}}</button>{{end}}
  </div>
  <details class="ajuda" style="margin-top:12px"><summary>Como ler este relatório</summary><ul>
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
{{if not .R.Achados}}<div class="card">Nenhum achado.</div>{{end}}
{{range .R.Achados}}
<details class="achado" data-sev="{{cls .Severidade}}" style="--c:var(--{{cls .Severidade}})" {{if ge .Severidade 3}}open{{end}}>
  <summary><span class="sev {{cls .Severidade}}">{{.Severidade}}</span><h3>{{.Titulo}}</h3>
    <span class="tag">{{if .NovoNaBase}}novo desde a linha de base{{if .Tecnica}} · {{end}}{{end}}{{if .NaLinhaBase}}já existia na linha de base{{if .Tecnica}} · {{end}}{{end}}{{if .Tecnica}}<a href="{{.URLTecnica}}" target="_blank" rel="noopener">{{.Tecnica}}</a>{{if .TecnicaNome}} {{.TecnicaNome}}{{end}}{{end}}{{if .Horario}} · {{tp .Horario}}{{end}}</span></summary>
  <div class="corpo">
    <div class="lbl">O que significa</div><div>{{.Explicacao}}</div>
    <div class="lbl">O que fazer</div><div>{{.Recomendacao}}</div>
    {{with .Sigma}}<div class="lbl">Regra de detecção</div><div class="ajuda">Sigma <code>{{.Arquivo}}</code> (id {{.ID}}, status {{.Status}}) · autor: {{.Autor}} · {{.Ocorrencias}} evento(s) · regra do SigmaHQ sob a <a href="https://github.com/SigmaHQ/Detection-Rule-License" target="_blank" rel="noopener">Detection Rule License 1.1</a>{{if .Tecnicas}} · ATT&amp;CK: {{range $i, $t := .Tecnicas}}{{if $i}}, {{end}}{{$t}}{{end}}{{end}}{{range .Referencias}}<br><a href="{{.}}" target="_blank" rel="noopener">{{.}}</a>{{end}}</div>{{end}}
    <div class="lbl">Evidências</div>
    {{range .Evidencias}}<pre><b>{{.Arquivo}}</b>
{{.Trecho}}</pre>{{end}}
  </div>
</details>
{{end}}
</section>

{{if .R.Mudancas}}
<section class="card" id="mudancas"><h2>O que mudou desde a linha de base ({{len .R.Mudancas}})</h2>
<p class="ajuda">Linha de base: {{.R.Base.Hostname}}, coletada em {{t .R.Base.Started}} UTC (caso {{.R.Base.CaseID}}). "Novo" é o que apareceu depois; "removido" é o que existia e sumiu.</p>
<input type="search" placeholder="Filtrar mudanças…" data-alvo="tmud">
<div class="tabela"><table id="tmud"><thead><tr><th>Peso</th><th>Categoria</th><th>Tipo</th><th>Item</th><th>Arquivo</th></tr></thead><tbody>
{{range .R.Mudancas}}<tr><td><span class="sev {{cls .Peso}}">{{.Peso}}</span></td><td>{{.Categoria}}</td><td>{{.Tipo}}</td><td class="d">{{.Item}}</td><td>{{.Arquivo}}</td></tr>{{end}}
</tbody></table></div></section>
{{end}}

{{with .R.Windows}}{{if .Execucoes}}
<section class="card" id="execucoes"><h2>Programas executados ou presentes ({{len .Execucoes}} registros)</h2>
<p class="ajuda">Reúne Prefetch, Amcache, Shimcache, BAM e UserAssist, lidos diretamente dos arquivos coletados{{if .Hives}} (hives: {{range $i, $h := .Hives}}{{if $i}}; {{end}}{{$h}}{{end}}){{end}}. O significado do horário muda conforme a fonte: veja a coluna "tipo". Shimcache e Amcache provam que o arquivo existiu, não necessariamente que rodou.{{if gt (len .Execucoes) 3000}} Aqui aparecem os 3.000 mais recentes; a lista completa está em execucoes.csv.{{end}}</p>
<input type="search" placeholder="Filtrar (ex.: temp, psexec, nome do usuário)…" data-alvo="texec">
<div class="tabela"><table id="texec"><thead><tr><th style="width:150px">Horário (UTC)</th><th>Tipo</th><th>Fonte</th><th>Caminho</th><th>Execuções</th><th>Usuário</th><th>Detalhe</th></tr></thead><tbody>
{{range $i, $x := .Execucoes}}{{if lt $i 3000}}<tr><td>{{t $x.Horario}}</td><td>{{$x.TipoHorario}}</td><td>{{$x.Fonte}}</td><td class="d">{{$x.Caminho}}</td><td>{{if $x.Execucoes}}{{$x.Execucoes}}{{end}}</td><td>{{$x.Usuario}}</td><td class="d">{{$x.Detalhe}}{{if $x.SHA1}} sha1 {{$x.SHA1}}{{end}}</td></tr>{{end}}{{end}}
</tbody></table></div></section>
{{end}}{{if .USB}}
<section class="card" id="usb"><h2>Dispositivos de armazenamento USB ({{len .USB}})</h2>
<p class="ajuda">Dispositivos já conectados, segundo o registro (USBSTOR). Útil para avaliar vazamento de dados por mídia removível.</p>
<div class="tabela"><table><thead><tr><th>Dispositivo</th><th>Serial</th><th>Primeira conexão (UTC)</th><th>Última conexão (UTC)</th><th>Última remoção (UTC)</th></tr></thead><tbody>
{{range .USB}}<tr><td class="d">{{if .Nome}}{{.Nome}}{{else}}{{.Dispositivo}}{{end}}</td><td>{{.Serial}}</td><td>{{t .Primeira}}</td><td>{{t .Ultima}}</td><td>{{t .Remocao}}</td></tr>{{end}}
</tbody></table></div></section>
{{end}}{{if .Recentes}}
<section class="card" id="recentes"><h2>Arquivos e pastas abertos pelos usuários ({{len .Recentes}})</h2>
<p class="ajuda">Vem dos atalhos da pasta Recent e das Jump Lists (as listas de recentes e fixados de cada aplicativo). Cada linha prova que o destino foi aberto naquela conta; a data e o tamanho do destino são os do momento em que o atalho foi gravado. Unidades removíveis e de rede ajudam a avaliar cópia de dados para fora da máquina.{{if gt (len .Recentes) 2000}} Aqui aparecem os 2.000 mais recentes; a lista completa está em arquivos_recentes.csv.{{end}}</p>
<input type="search" data-alvo="trecentes" placeholder="Filtrar (ex.: nome do arquivo, usuário, removível)…">
<div class="tabela"><table id="trecentes"><thead><tr><th style="width:150px">Último uso (UTC)</th><th>Fonte</th><th>Usuário</th><th>Destino</th><th>Unidade</th><th>Modificação do destino</th><th>Detalhe</th></tr></thead><tbody>
{{range $i, $x := .Recentes}}{{if lt $i 2000}}<tr><td>{{t $x.Horario}}</td><td>{{$x.Fonte}}{{if $x.Aplicativo}}<br><small>{{$x.Aplicativo}}</small>{{end}}</td><td>{{$x.Usuario}}</td><td class="d">{{$x.Destino}}{{if $x.Argumentos}} {{$x.Argumentos}}{{end}}</td><td>{{$x.TipoUnidade}}{{if $x.SerieVolume}} {{$x.SerieVolume}}{{end}}</td><td>{{t $x.ModificacaoAlvo}}</td><td class="d">{{if $x.Aberturas}}{{$x.Aberturas}} abertura(s) {{end}}{{if $x.Fixado}}fixado {{end}}{{if $x.Maquina}}máquina {{$x.Maquina}}{{end}}</td></tr>{{end}}{{end}}
</tbody></table></div></section>
{{end}}{{range .USN}}
<section class="card"><h2>Diário de alterações do NTFS ($UsnJrnl)</h2>
<p class="ajuda">{{.Registros}} registros entre {{t .Inicio}} e {{t .Fim}} UTC: {{.Criados}} criações, {{.Apagados}} exclusões e {{.Renomeados}} renomeações de arquivos e pastas. {{if .ComMFT}}Os caminhos foram reconstruídos com a $MFT da coleta.{{else}}A coleta não tem a $MFT; os caminhos vêm só do próprio diário.{{end}}{{if .SemCaminho}} {{.SemCaminho}} mudança(s) ficaram sem caminho completo (começam com ?\).{{end}} A lista completa está em usn.csv; a linha do tempo abaixo mostra as mudanças em programas, scripts, pacotes compactados e imagens de disco.{{if .Descartadas}} As {{.Descartadas}} mudanças mais antigas foram descartadas.{{end}}</p></section>
{{end}}{{end}}

{{with .R.Linux}}<section class="card" id="linux"><h2>Sessões, auditoria e contêineres</h2>
<p class="ajuda">Lido dos registros binários de sessão (wtmp e btmp), do log do auditd e do inventário do Docker. {{.Logins}} login(s) e {{.LoginsFalhos}} tentativa(s) com falha estão em sessoes.csv{{if .Execucoes}}; {{len .Execucoes}} execução(ões) de programa registradas pelo auditd estão em auditd_execucoes.csv{{end}}. Os logins e os comandos suspeitos também entram na linha do tempo.{{if .TemBodyfile}} A coleta traz o arquivo arquivos/bodyfile.txt, com as datas dos arquivos de sistema no formato do Sleuth Kit: <code>mactime -b bodyfile.txt -d</code> gera a linha do tempo do sistema de arquivos.{{end}}</p>
{{if .Conteineres}}<div class="tabela"><table><thead><tr><th style="width:150px">Criado (UTC)</th><th>Contêiner</th><th>Imagem</th><th>Comando</th><th>Estado</th><th>Pastas da máquina montadas</th><th>Observações</th></tr></thead><tbody>
{{range .Conteineres}}<tr><td>{{t .Criado}}</td><td>{{.Nome}}<br><small>{{.ID}}</small></td><td class="d">{{.Imagem}}</td><td class="d">{{.Comando}}</td><td>{{.Estado}}</td><td class="d">{{range .Montagens}}{{.}}<br>{{end}}</td><td>{{if .Privilegiado}}<b>privilegiado</b> {{end}}{{if eq .Rede "host"}}rede da máquina {{end}}{{if eq .PID "host"}}processos da máquina {{end}}{{range .Capacidades}}{{.}} {{end}}</td></tr>{{end}}
</tbody></table></div>{{end}}</section>
{{end}}
{{with .R.Navegadores}}<section class="card" id="downloads"><h2>Navegadores: {{.Downloads}} download(s) e {{.Visitas}} visita(s)</h2>
<p class="ajuda">Lido do histórico de {{len .Bancos}} perfil(is) de navegador (Chrome, Edge e derivados do Chromium; Firefox). O hash SHA-256 só existe nos navegadores baseados no Chromium. As visitas estão em navegacao.csv e, as mais recentes, na linha do tempo.</p>
{{if $.R.Downloads}}<input type="search" data-alvo="tdown" placeholder="Filtrar downloads (ex.: .exe, nome do site, usuário)…">
<div class="tabela"><table id="tdown"><thead><tr><th style="width:150px">Início (UTC)</th><th>Navegador</th><th>Usuário</th><th>URL</th><th>Arquivo gravado</th><th>Tamanho</th><th>Estado</th></tr></thead><tbody>
{{range $i, $x := $.R.Downloads}}{{if lt $i 2000}}<tr><td>{{t $x.Horario}}</td><td>{{$x.Navegador}}</td><td>{{$x.Usuario}}</td><td class="d">{{$x.URL}}</td><td class="d">{{$x.Destino}}{{if $x.SHA256}}<br><small>sha256 {{$x.SHA256}}</small>{{end}}</td><td>{{$x.Bytes}}</td><td>{{$x.Estado}}{{if $x.Sinalizado}}<br><b>{{$x.Sinalizado}}</b>{{end}}</td></tr>{{end}}{{end}}
</tbody></table></div>{{end}}</section>
{{end}}
<section class="card" id="linha"><h2>Linha do tempo (<span id="lt-total">{{len .Eventos}}</span> eventos)</h2>
<p class="ajuda">Horários em UTC. Reúne processos, eventos do sistema, execuções (Prefetch, BAM, UserAssist, Amcache), detecções Sigma, dispositivos USB, arquivos abertos (atalhos e Jump Lists), criações e exclusões do diário USN, navegação e downloads, arquivos e achados. O gráfico mostra a quantidade de eventos por período (em laranja, os destaques); clique numa barra para ver só aquele período.{{if .Cortados}} {{.Cortados}} eventos mais antigos foram omitidos aqui; a lista completa está em linha_do_tempo.csv.{{end}}</p>
<div id="lt-hist" class="hist" title="clique para filtrar o período"></div><div class="eixo"><span id="lt-ini"></span><span id="lt-per"></span><span id="lt-fim"></span></div>
<div class="chips" id="lt-fontes"></div>
<input type="search" id="lt-busca" placeholder="Filtrar linha do tempo (ex.: powershell, 4625, mimikatz, nome do usuário)…">
<label class="ajuda"><input type="checkbox" id="sodest"> só destaques</label> <button id="lt-limpa" style="display:none">limpar período</button> <span class="ajuda" id="lt-cont"></span>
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
<footer>Gerado por {{.R.Ferramenta}} em {{t .R.GeradoEm}} UTC · Análise automática para triagem; confirme os achados antes de tomar decisões definitivas.</footer>
<script>
(function(){
  var ativos={};
  document.querySelectorAll('#filtros button').forEach(function(b){b.onclick=function(){
    var s=b.dataset.sev;ativos[s]=!ativos[s];b.classList.toggle('on',ativos[s]);
    var algum=Object.keys(ativos).some(function(k){return ativos[k]});
    document.querySelectorAll('details.achado').forEach(function(d){d.style.display=(!algum||ativos[d.dataset.sev])?'':'none'});
  }});
  function filtra(inp){var q=inp.value.toLowerCase(),t=document.getElementById(inp.dataset.alvo);
    t.querySelectorAll('tbody tr').forEach(function(tr){tr.style.display=(!q||tr.textContent.toLowerCase().indexOf(q)>=0)?'':'none'})}
  document.querySelectorAll('input[type=search][data-alvo]').forEach(function(i){i.oninput=function(){filtra(i)}});
})();
(function(){
  var ev=JSON.parse(document.getElementById('lt-dados').textContent||'[]');if(!ev.length)return;
  var $=function(id){return document.getElementById(id)};
  var cores={'crítica':'var(--critica)','alta':'var(--alta)','média':'var(--media)','baixa':'var(--baixa)','info':'var(--info)'};
  var ms=ev.map(function(e){return Date.parse(e.t.replace(' ','T')+'Z')});
  var ini=Math.min.apply(null,ms),fim=Math.max.apply(null,ms),span=Math.max(fim-ini,1);
  var H=3600e3,D=24*H,passo=span<=3*D?H:(span<=120*D?D:7*D),nb=Math.min(Math.floor(span/passo)+1,400);
  if(nb===400)passo=Math.ceil(span/399);
  var fontes={},ativas={},per=null,q='',so=false,lim=500;
  ev.forEach(function(e){fontes[e.f]=(fontes[e.f]||0)+1});
  Object.keys(fontes).sort().forEach(function(f){ativas[f]=true;var l=document.createElement('label');
    l.innerHTML='<input type="checkbox" checked>'+f.replace(/[<&]/g,'')+' ('+fontes[f]+')';l.firstChild.onchange=function(){ativas[f]=this.checked;lim=500;desenha()};$('lt-fontes').appendChild(l)});
  function passa(e,i,semPer){if(!ativas[e.f])return false;if(so&&!e.x)return false;if(!semPer&&per&&(ms[i]<per[0]||ms[i]>=per[1]))return false;
    if(q){var s=(e.t+' '+e.f+' '+e.ti+' '+e.d+' '+(e.a||'')).toLowerCase();if(s.indexOf(q)<0)return false}return true}
  function fmt(t){return new Date(t).toISOString().slice(0,passo<D?16:10).replace('T',' ')}
  function hist(){var tot=new Array(nb).fill(0),dst=new Array(nb).fill(0),mx=1;
    ev.forEach(function(e,i){if(!passa(e,i,true))return;var b=Math.floor((ms[i]-ini)/passo);tot[b]++;if(e.x)dst[b]++;});
    tot.forEach(function(v){if(v>mx)mx=v});var h=$('lt-hist');h.innerHTML='';
    tot.forEach(function(v,b){var d=document.createElement('div'),a=ini+b*passo;d.style.height=(v?Math.max(3,90*v/mx):0)+'px';
      d.title=fmt(a)+': '+v+' evento(s)'+(dst[b]?', '+dst[b]+' destaque(s)':'');if(dst[b]){var k=document.createElement('i');k.style.height=(100*dst[b]/v)+'%';d.appendChild(k)}
      if(per&&per[0]===a)d.className='sel';d.onclick=function(){per=[a,a+passo];lim=500;$('lt-limpa').style.display='';desenha()};h.appendChild(d)});
    $('lt-ini').textContent=fmt(ini);$('lt-fim').textContent=fmt(fim);$('lt-per').textContent=per?('período: '+fmt(per[0])):''}
  function desenha(){hist();var tb=document.querySelector('#tlinha tbody'),html=[],n=0,m=0;
    ev.forEach(function(e,i){if(!passa(e,i))return;m++;if(n>=lim)return;n++;
      var c=e.n?'<span style="background:'+(cores[e.n]||'var(--info)')+'" title="'+e.n+'"></span>':'';
      html.push('<tr'+(e.x?' class="dest"':'')+'><td class="n">'+c+'</td><td>'+e.t+'</td><td>'+esc(e.f)+'</td><td>'+esc(e.ti)+'</td><td class="d">'+esc(e.d)+(e.a?'<br><small style="color:var(--mut)">'+esc(e.a)+'</small>':'')+'</td></tr>')});
    tb.innerHTML=html.join('');$('lt-cont').textContent=m+' evento(s) no filtro'+(m>n?', mostrando '+n:'');$('lt-mais').style.display=m>n?'':'none'}
  function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')}
  var tmr;$('lt-busca').oninput=function(){var v=this.value.toLowerCase();clearTimeout(tmr);tmr=setTimeout(function(){q=v;lim=500;desenha()},150)};
  $('sodest').onchange=function(){so=this.checked;lim=500;desenha()};
  $('lt-limpa').onclick=function(){per=null;this.style.display='none';desenha()};
  $('lt-mais').onclick=function(){lim+=1000;desenha()};
  desenha();
})();
</script>
</body></html>`
