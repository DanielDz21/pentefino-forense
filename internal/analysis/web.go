package analysis

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

var reScriptWeb = regexp.MustCompile(`(?i)\.(php\d?|phtml|phar|asp|aspx|ashx|asmx|jsp|jspx|cfm|cgi|pl|py|sh|war)$`)

const diasScriptWeb = 7

// scriptsWeb aponta os scripts das pastas de sites alterados nos últimos dias
// antes da coleta: é onde um webshell aparece. A lista vem de arquivos/web.csv
// (artefato arquivos.web, com data e hash, sem o conteúdo).
func scriptsWeb(c *Coleta) []Achado {
	linhas := c.CSV("arquivos/web.csv")
	if len(linhas) == 0 {
		return nil
	}
	ref := c.Manifest.Started
	if ref.IsZero() {
		ref = time.Now().UTC()
	}
	type item struct {
		quando time.Time
		trecho string
	}
	var recentes []item
	for _, l := range linhas {
		if !reScriptWeb.MatchString(l["caminho"]) {
			continue
		}
		t, err := time.Parse(time.RFC3339, l["mtime_utc"])
		if err != nil || t.After(ref.Add(24*time.Hour)) || ref.Sub(t) > diasScriptWeb*24*time.Hour {
			continue
		}
		recentes = append(recentes, item{t, fmt.Sprintf("%s | modificado em %s | %s bytes | sha256 %s", l["caminho"], t.UTC().Format("2006-01-02 15:04:05Z"), l["tamanho"], l["sha256"])})
	}
	if len(recentes) == 0 {
		return nil
	}
	sort.Slice(recentes, func(i, j int) bool { return recentes[i].quando.After(recentes[j].quando) })
	a := novo("web.script_recente", Baixa, "persistencia", "T1505.003", fmt.Sprintf("Scripts alterados na pasta do site nos últimos %d dias (%d)", diasScriptWeb, len(recentes)),
		"Arquivos executáveis pelo servidor web (PHP, ASP.NET, JSP e semelhantes) foram criados ou alterados pouco antes da coleta. Um webshell é exatamente isso: um script pequeno deixado na pasta do site para dar comandos pelo navegador. Publicações legítimas do site também aparecem aqui.",
		"Compare a lista com a última publicação conhecida do site. Para os arquivos que ninguém reconhece, preserve uma cópia, consulte o hash e procure as requisições a eles nos logs do servidor web.").
		em(recentes[0].quando).chave("web.script_recente")
	for i, it := range recentes {
		if i == 25 {
			break
		}
		a = a.com("arquivos/web.csv", strings.TrimSpace(it.trecho))
	}
	return []Achado{a}
}
