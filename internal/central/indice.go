package central

import (
	"html/template"
	"os"
	"path/filepath"

	"github.com/DanielDz21/pentefino-forense/internal/analysis"
)

const maxLinhasIndice = 500

// gravarIndice escreve saida/index.html: os casos e a fila de pacotes, do mais
// recente ao mais antigo. Quem chama é gravarPaginas, com pagMu.
func (c *Central) gravarIndice(casos []Caso) error {
	type linha struct {
		Registro
		Classe string
	}
	var linhas []linha
	contagem := map[string]int{}
	registros := c.registrosCopia()
	for i := len(registros) - 1; i >= 0; i-- {
		r := registros[i]
		contagem[r.Resultado]++
		if len(linhas) < maxLinhasIndice && r.Resultado != ResRepetido {
			cl := map[string]string{"crítica": "critica", "alta": "alta", "média": "media", "baixa": "baixa", "info": "info"}[r.Nivel]
			if r.Resultado == ResQuarentena || r.Resultado == ResErro {
				cl = "critica"
			}
			linhas = append(linhas, linha{r, cl})
		}
	}
	_, errCons := os.Stat(filepath.Join(c.Saida(), "consolidado", "consolidado.html"))
	tmp := filepath.Join(c.Saida(), ".index.html.tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	err = tplIndice.Execute(f, map[string]any{
		"Linhas": linhas, "Contagem": contagem, "Consolidado": errCons == nil, "Casos": casos,
		"Gerado": c.cfg.Agora().UTC(), "Versao": c.cfg.Versao,
		"Estilo": template.HTML(analysis.EstiloHTML()), "Marca": template.HTML(analysis.MarcaHTML()),
	})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, filepath.Join(c.Saida(), "index.html"))
}

var tplIndice = template.Must(template.New("indice").Funcs(funcsPaginas).Parse(`<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Central de triagem</title>{{.Estilo}}
<style>.card{overflow-x:auto}td a{color:inherit}</style></head><body>
<header><div class="topo">{{.Marca}}
  <h1>Central de triagem</h1>
  <dl class="ficha"><div><dt>Analisados</dt><dd>{{index .Contagem "analisado"}}</dd></div><div><dt>Em quarentena</dt><dd>{{index .Contagem "quarentena"}}</dd></div><div><dt>Com erro</dt><dd>{{index .Contagem "erro"}}</dd></div><div><dt>Atualizado em</dt><dd>{{data .Gerado}}</dd></div></dl>
  {{if .Consolidado}}<nav><a href="consolidado/consolidado.html">Consolidado entre máquinas</a></nav>{{end}}
</div></header><div class="escala"></div>
<main>
{{if .Casos}}<section class="card"><h2>Casos ({{len .Casos}})</h2>
<p class="ajuda">Um caso reúne os pacotes coletados com o mesmo <code>-caso</code>. A página de cada um mostra as máquinas, o histórico da equipe e, com duas máquinas ou mais, o mapa do incidente.</p>
<table><thead><tr><th>Caso</th><th>Estado</th><th>Responsável</th><th>Máquinas</th><th>Maior risco</th><th>Último pacote</th></tr></thead><tbody>
{{range .Casos}}<tr><td><a href="casos/{{.Slug}}/index.html">{{.Nome}}</a></td><td>{{.Estado}}</td><td>{{if .Responsavel}}{{.Responsavel}}{{else}}<span class="mut">ninguém ainda</span>{{end}}</td>
<td>{{len .Maquinas}}</td><td><span class="sev {{cls .Nivel}}">{{.Nivel}}</span> {{.Risco}}</td><td>{{data .Ultimo}}</td></tr>{{end}}
</tbody></table>
</section>{{end}}
<section class="card"><h2>Pacotes recebidos</h2>
<p class="ajuda">Do mais recente para o mais antigo. Pacote em quarentena falhou na conferência (hash, selo ou assinatura) e não foi analisado: o motivo está na linha e na pasta <code>quarentena/</code>.</p>
{{if not .Linhas}}<p>Nenhum pacote ainda.</p>{{else}}
<table><thead><tr><th>Recebido</th><th>Máquina</th><th>Caso</th><th>Situação</th><th>Risco</th><th>Resultado</th></tr></thead><tbody>
{{range .Linhas}}<tr>
<td>{{data .Quando}}</td><td>{{if .Host}}{{.Host}}{{else}}<span class="mut">{{.Arquivo}}</span>{{end}}</td><td>{{.Caso}}</td>
<td><span class="sev {{.Classe}}">{{if eq .Resultado "analisado"}}{{.Nivel}}{{else}}{{.Resultado}}{{end}}</span></td>
<td>{{if eq .Resultado "analisado"}}{{.Risco}}{{end}}</td>
<td>{{if .Relatorio}}<a href="{{.Relatorio}}">{{.Veredito}}</a>{{if .Base}} <span class="mut">(comparado com a linha de base)</span>{{end}}{{else}}{{.Motivo}}{{end}}</td>
</tr>{{end}}
</tbody></table>{{end}}
</section>
</main>
<footer>pentefino-forense {{.Versao}} · central</footer>
</body></html>
`))
