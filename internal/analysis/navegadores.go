package analysis

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/sqlite"
)

// Navegacao é uma visita ou um download tirado do histórico de um navegador.
type Navegacao struct {
	Horario    time.Time `json:"horario_utc"`
	Tipo       string    `json:"tipo"` // "visita" ou "download"
	Navegador  string    `json:"navegador"`
	Usuario    string    `json:"usuario,omitempty"`
	Perfil     string    `json:"perfil,omitempty"`
	URL        string    `json:"url"`
	Titulo     string    `json:"titulo,omitempty"`
	Destino    string    `json:"destino,omitempty"`    // arquivo gravado, nos downloads
	Bytes      int64     `json:"bytes,omitempty"`      // tamanho recebido
	Estado     string    `json:"estado,omitempty"`     // concluído, cancelado, interrompido, em andamento
	Origem     string    `json:"origem,omitempty"`     // página de onde o download partiu
	SHA256     string    `json:"sha256,omitempty"`     // só no Chrome e derivados
	Sinalizado string    `json:"sinalizado,omitempty"` // aviso de perigo dado pelo navegador
	Fim        time.Time `json:"fim_utc"`
	Arquivo    string    `json:"arquivo"`
}

// ResumoNavegacao conta o que foi lido dos navegadores.
type ResumoNavegacao struct {
	Bancos    []string `json:"bancos"`
	Visitas   int      `json:"visitas"`
	Downloads int      `json:"downloads"`
}

const maxVisitasNaLinha = 5000

var (
	// programas, scripts, instaladores e imagens de disco: o que interessa num download
	reDownloadPrograma = regexp.MustCompile(`(?i)\.(exe|msi|msix|scr|com|pif|cpl|dll|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|jar|lnk|iso|img|vhd|vhdx|sh|run|bin|elf|deb|rpm|appimage|py|pl)$`)
	estadosChrome      = map[int64]string{0: "em andamento", 1: "concluído", 2: "cancelado", 3: "interrompido", 4: "interrompido"}
	perigosChrome      = map[int64]string{2: "endereço perigoso", 3: "conteúdo perigoso", 5: "conteúdo incomum", 7: "site perigoso", 8: "programa potencialmente indesejado",
		12: "conta comprometida (arquivo perigoso)", 14: "roubo de cookies"}
)

func navegadorDoCaminho(arq string) string {
	l := strings.ToLower(arq)
	switch {
	case strings.Contains(l, "firefox"):
		return "Firefox"
	case strings.Contains(l, "microsoft/edge") || strings.Contains(l, "microsoft-edge"):
		return "Edge"
	case strings.Contains(l, "brave"):
		return "Brave"
	case strings.Contains(l, "google/chrome") || strings.Contains(l, "google-chrome"):
		return "Chrome"
	case strings.Contains(l, "chromium"):
		return "Chromium"
	case strings.Contains(l, "opera"):
		return "Opera"
	case strings.Contains(l, "vivaldi"):
		return "Vivaldi"
	}
	return "navegador Chromium"
}

// usuarioDoCaminho acha o dono do perfil num caminho de coleta do Windows
// (.../Users/<nome>/...) ou do Linux (.../home/<nome>/... ou .../root/...).
func usuarioDoCaminho(arq string) string {
	ps := strings.Split(arq, "/")
	for i, p := range ps {
		if (strings.EqualFold(p, "Users") || p == "home") && i+1 < len(ps) {
			return ps[i+1]
		}
		if p == "root" && i == 1 {
			return "root"
		}
	}
	return ""
}

func inteiro(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case float64:
		return int64(x)
	}
	return 0
}

func texto(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	}
	return ""
}

// tempoChrome converte microssegundos desde 1601 (formato do Chromium).
func tempoChrome(v int64) time.Time {
	if v <= 0 {
		return time.Time{}
	}
	return time.Unix(v/1000000-11644473600, (v%1000000)*1000).UTC()
}

// tempoFirefox converte microssegundos desde 1970 (formato PRTime).
func tempoFirefox(v int64) time.Time {
	if v <= 0 {
		return time.Time{}
	}
	return time.Unix(v/1000000, (v%1000000)*1000).UTC()
}

// historicoNavegadores lê o histórico e os downloads de todos os bancos de
// navegador presentes na coleta.
func historicoNavegadores(c *Coleta) ([]Navegacao, *ResumoNavegacao, []string) {
	var out []Navegacao
	var avisos []string
	res := &ResumoNavegacao{}
	for _, e := range c.Manifest.Entries {
		arq := e.File
		base := path.Base(arq)
		if arq == "" || e.Status == "falha" || (base != "History" && base != "places.sqlite") {
			continue
		}
		if base == "History" && !strings.Contains(arq, "User Data") && !regexp.MustCompile(`(?i)chrom|edge|brave|opera|vivaldi`).MatchString(arq) {
			continue // "History" de outro programa
		}
		r, tam, fechar, err := c.AbrirAleatorio(arq)
		if err != nil {
			continue
		}
		b, err := sqlite.Abrir(r, tam, c.Ler(arq+"-wal"))
		if err != nil {
			fechar()
			avisos = append(avisos, fmt.Sprintf("Histórico de navegador %s não pôde ser lido: %v", arq, err))
			continue
		}
		base0 := Navegacao{Navegador: navegadorDoCaminho(arq), Usuario: usuarioDoCaminho(arq), Perfil: path.Base(path.Dir(arq)), Arquivo: arq}
		var ns []Navegacao
		if base == "History" {
			ns, err = historicoChromium(b, base0)
		} else {
			ns, err = historicoFirefox(b, base0)
		}
		fechar()
		if err != nil {
			avisos = append(avisos, fmt.Sprintf("Histórico de navegador %s lido só em parte: %v", arq, err))
		}
		if len(ns) > 0 || err == nil {
			res.Bancos = append(res.Bancos, arq)
		}
		out = append(out, ns...)
	}
	for _, n := range out {
		if n.Tipo == "download" {
			res.Downloads++
		} else {
			res.Visitas++
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Horario.Before(out[j].Horario) })
	if len(res.Bancos) == 0 {
		return nil, nil, avisos
	}
	return out, res, avisos
}

func historicoChromium(b *sqlite.Banco, base Navegacao) ([]Navegacao, error) {
	var out []Navegacao
	type pagina struct{ url, titulo string }
	urls := map[int64]pagina{}
	var primeiroErro error
	guarda := func(err error) {
		if err != nil && primeiroErro == nil {
			primeiroErro = err
		}
	}
	guarda(b.Linhas("urls", func(id int64, l map[string]any) error {
		urls[id] = pagina{texto(l["url"]), texto(l["title"])}
		return nil
	}))
	guarda(b.Linhas("visits", func(_ int64, l map[string]any) error {
		p := urls[inteiro(l["url"])]
		n := base
		n.Tipo, n.Horario, n.URL, n.Titulo = "visita", tempoChrome(inteiro(l["visit_time"])), p.url, p.titulo
		if n.URL != "" {
			out = append(out, n)
		}
		return nil
	}))
	if _, ok := b.Tabelas()["downloads"]; !ok {
		return out, primeiroErro
	}
	// A cadeia de URLs de cada download: a última é a que entregou o arquivo.
	cadeia := map[int64]string{}
	indice := map[int64]int64{}
	_ = b.Linhas("downloads_url_chains", func(_ int64, l map[string]any) error {
		id, i := inteiro(l["id"]), inteiro(l["chain_index"])
		if _, ok := cadeia[id]; !ok || i >= indice[id] {
			cadeia[id], indice[id] = texto(l["url"]), i
		}
		return nil
	})
	guarda(b.Linhas("downloads", func(id int64, l map[string]any) error {
		n := base
		n.Tipo, n.Horario, n.Fim = "download", tempoChrome(inteiro(l["start_time"])), tempoChrome(inteiro(l["end_time"]))
		n.URL = cadeia[inteiro(l["id"])]
		if n.URL == "" {
			n.URL = texto(l["tab_url"])
		}
		n.Destino = texto(l["target_path"])
		if n.Destino == "" {
			n.Destino = texto(l["current_path"])
		}
		n.Bytes = inteiro(l["received_bytes"])
		n.Estado = estadosChrome[inteiro(l["state"])]
		n.Origem = texto(l["tab_url"])
		if n.Origem == "" {
			n.Origem = texto(l["referrer"])
		}
		if h, ok := l["hash"].([]byte); ok && len(h) == 32 {
			n.SHA256 = hex.EncodeToString(h)
		}
		n.Sinalizado = perigosChrome[inteiro(l["danger_type"])]
		out = append(out, n)
		return nil
	}))
	return out, primeiroErro
}

func historicoFirefox(b *sqlite.Banco, base Navegacao) ([]Navegacao, error) {
	var out []Navegacao
	type pagina struct{ url, titulo string }
	lugares := map[int64]pagina{}
	var primeiroErro error
	guarda := func(err error) {
		if err != nil && primeiroErro == nil {
			primeiroErro = err
		}
	}
	guarda(b.Linhas("moz_places", func(id int64, l map[string]any) error {
		lugares[id] = pagina{texto(l["url"]), texto(l["title"])}
		return nil
	}))
	guarda(b.Linhas("moz_historyvisits", func(_ int64, l map[string]any) error {
		p := lugares[inteiro(l["place_id"])]
		n := base
		n.Tipo, n.Horario, n.URL, n.Titulo = "visita", tempoFirefox(inteiro(l["visit_date"])), p.url, p.titulo
		if n.URL != "" {
			out = append(out, n)
		}
		return nil
	}))
	// Downloads ficam em anotações da página de origem.
	atributos := map[int64]string{}
	_ = b.Linhas("moz_anno_attributes", func(id int64, l map[string]any) error {
		atributos[id] = texto(l["name"])
		return nil
	})
	downloads := map[int64]*Navegacao{}
	var ordem []int64
	_ = b.Linhas("moz_annos", func(_ int64, l map[string]any) error {
		nome := atributos[inteiro(l["anno_attribute_id"])]
		if !strings.HasPrefix(nome, "downloads/") {
			return nil
		}
		lugar := inteiro(l["place_id"])
		d := downloads[lugar]
		if d == nil {
			n := base
			n.Tipo, n.URL, n.Titulo = "download", lugares[lugar].url, lugares[lugar].titulo
			d = &n
			downloads[lugar] = d
			ordem = append(ordem, lugar)
		}
		switch nome {
		case "downloads/destinationFileURI":
			d.Destino = arquivoDeURI(texto(l["content"]))
			d.Horario = tempoFirefox(inteiro(l["dateAdded"]))
		case "downloads/metaData":
			var m struct {
				State    int64 `json:"state"`
				EndTime  int64 `json:"endTime"`
				FileSize int64 `json:"fileSize"`
			}
			if json.Unmarshal([]byte(texto(l["content"])), &m) == nil {
				d.Bytes = m.FileSize
				if m.EndTime > 0 {
					d.Fim = time.UnixMilli(m.EndTime).UTC()
				}
				d.Estado = map[int64]string{0: "em andamento", 1: "concluído", 2: "interrompido", 3: "cancelado", 4: "interrompido",
					5: "bloqueado pelo controle parental", 6: "bloqueado pela política", 8: "bloqueado (perigoso)"}[m.State]
				if m.State == 8 {
					d.Sinalizado = "bloqueado como perigoso"
				}
			}
		}
		return nil
	})
	for _, k := range ordem {
		d := downloads[k]
		if d.Horario.IsZero() {
			d.Horario = d.Fim
		}
		out = append(out, *d)
	}
	return out, primeiroErro
}

// arquivoDeURI transforma file:///C:/Users/ana/x.exe em C:\Users\ana\x.exe e
// file:///home/ana/x.sh em /home/ana/x.sh.
func arquivoDeURI(u string) string {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "file" {
		return u
	}
	c := p.Path
	if len(c) > 3 && c[0] == '/' && c[2] == ':' {
		return strings.ReplaceAll(c[1:], "/", `\`)
	}
	return c
}

// analisarNavegacao transforma o histórico em eventos da linha do tempo e em
// achados sobre os downloads.
func analisarNavegacao(ns []Navegacao, execs []Execucao) ([]Achado, []Evento) {
	var as []Achado
	var linha []Evento
	executados := map[string]Execucao{}
	for _, x := range execs {
		if x.Fonte == "Amcache" || (x.Fonte == "Shimcache" && !strings.Contains(x.Detalhe, "executado: sim")) {
			continue
		}
		if k := semUnidade(x.Caminho); strings.HasPrefix(k, `\`) {
			if a, ok := executados[k]; !ok || x.Horario.After(a.Horario) {
				executados[k] = x
			}
		}
	}
	visitas := 0
	for _, n := range ns {
		if n.Tipo == "visita" {
			visitas++
		}
	}
	pular := visitas - maxVisitasNaLinha
	programas := novo("nav.download.programa", Baixa, "execucao", "T1105", "Programas e scripts baixados pelo navegador",
		"O histórico dos navegadores registra o download de programas, scripts, instaladores ou imagens de disco. É a forma mais comum de uma ferramenta ou de um malware chegar à máquina; a maioria dos downloads é legítima.",
		"Confira a origem de cada arquivo. Para os que não forem reconhecidos, procure o arquivo e o hash nos vestígios de execução e em serviços de reputação.")
	qtdProgramas := 0
	for _, n := range ns {
		quem := n.Navegador
		if n.Usuario != "" {
			quem += " de " + n.Usuario
		}
		if n.Tipo == "visita" {
			if pular > 0 {
				pular--
				continue
			}
			if !n.Horario.IsZero() {
				linha = append(linha, Evento{Horario: n.Horario, Fonte: "navegador", Tipo: "página visitada", Descricao: resumir(n.URL+" "+n.Titulo+" ("+quem+")", 400), Arquivo: n.Arquivo,
					Campos: campos("url", n.URL, "usuario", n.Usuario, "navegador", n.Navegador, "titulo", n.Titulo)})
			}
			continue
		}
		trecho := fmt.Sprintf("%s | %s -> %s (%d bytes, %s) em %s", quem, n.URL, n.Destino, n.Bytes, n.Estado, n.Horario.Format("2006-01-02 15:04:05Z"))
		if n.SHA256 != "" {
			trecho += " sha256 " + n.SHA256
		}
		if n.Origem != "" && n.Origem != n.URL {
			trecho += " | página de origem: " + n.Origem
		}
		ev := Evento{Horario: n.Horario, Fonte: "navegador", Tipo: "download", Descricao: resumir(n.URL+" -> "+n.Destino+" ("+quem+", "+n.Estado+")", 400), Arquivo: n.Arquivo,
			Campos: campos("url", n.URL, "usuario", n.Usuario, "navegador", n.Navegador, "destino", n.Destino, "sha256", n.SHA256, "origem", n.Origem)}
		chave := "navdl|" + strings.ToLower(n.URL) + "|" + strings.ToLower(n.Destino)
		nome := baseNome(strings.ReplaceAll(n.Destino, "/", `\`))
		if n.Sinalizado != "" {
			ev.Destaque, ev.Nivel = true, Media.String()
			as = append(as, novo("nav.download.sinalizado", Media, "execucao", "T1204.002", "Download que o navegador considerou perigoso: "+nome,
				"O navegador marcou este download ("+n.Sinalizado+"). O usuário pode ter mantido o arquivo mesmo assim.",
				"Localize o arquivo, calcule o hash e verifique se ele foi aberto ou executado depois do download.").
				com(n.Arquivo, trecho).em(n.Horario).chave(chave))
		}
		if x, ok := executados[semUnidade(n.Destino)]; ok && reDownloadPrograma.MatchString(n.Destino) && !x.Horario.Before(n.Horario) {
			ev.Destaque, ev.Nivel = true, Media.String()
			as = append(as, novo("nav.download.executado", Media, "execucao", "T1204.002", "Programa baixado da internet e executado: "+nome,
				"O arquivo foi baixado pelo navegador e há vestígio de execução ("+x.Fonte+") depois do download. É a sequência típica de um anexo ou link malicioso, e também de qualquer instalação feita pelo usuário.",
				"Confirme com o usuário se a instalação foi intencional e consulte o hash em serviços de reputação.").
				com(n.Arquivo, trecho).
				com(x.Arquivo, fmt.Sprintf("%s: %s em %s (%s)", x.Fonte, x.Caminho, x.Horario.Format("2006-01-02 15:04:05Z"), x.TipoHorario)).
				em(n.Horario).chave(chave))
		} else if reDownloadPrograma.MatchString(n.Destino) && n.Sinalizado == "" {
			qtdProgramas++
			if len(programas.Evidencias) < 25 {
				programas = programas.com(n.Arquivo, trecho)
			}
			if programas.Horario == nil {
				programas = programas.em(n.Horario)
			}
		}
		if !n.Horario.IsZero() {
			linha = append(linha, ev)
		}
	}
	if qtdProgramas > 0 {
		programas.Titulo += fmt.Sprintf(" (%d)", qtdProgramas)
		as = append(as, programas)
	}
	return as, linha
}
