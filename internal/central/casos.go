package central

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/DanielDz21/pentefino-forense/internal/analysis"
	"github.com/DanielDz21/pentefino-forense/internal/cifra"
)

// Um caso reúne os pacotes coletados com o mesmo "-caso". O que a equipe
// decide sobre ele (estado, responsável, anotações) fica em casos.jsonl, na
// pasta da central: um arquivo só de acréscimo, uma linha por decisão, com
// data e autor. Nada disso toca nos pacotes nem nos relatórios: anotação
// nunca altera evidência, e o que foi escrito não é editado nem apagado.

// EventoCaso é uma linha de casos.jsonl.
type EventoCaso struct {
	Quando time.Time `json:"quando_utc"`
	Caso   string    `json:"caso"`
	Autor  string    `json:"autor"`
	Tipo   string    `json:"tipo"` // estado | responsavel | anotacao
	Valor  string    `json:"valor"`
}

const (
	TipoEstado      = "estado"
	TipoResponsavel = "responsavel"
	TipoAnotacao    = "anotacao"

	EstadoNovo      = "novo"
	EstadoEmAnalise = "em análise"
	EstadoEncerrado = "encerrado"

	maxAnotacao    = 4000
	maxResponsavel = 100
	maxCasosIndice = 500
)

func (c *Central) arqCasos() string { return filepath.Join(c.cfg.Pasta, "casos.jsonl") }

func (c *Central) lerCasos() error {
	f, err := os.Open(c.arqCasos())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var e EventoCaso
		// linha truncada por queda de energia não impede a central de subir
		if json.Unmarshal(sc.Bytes(), &e) != nil || e.Caso == "" || e.Tipo == "" {
			continue
		}
		c.eventos = append(c.eventos, e)
	}
	return sc.Err()
}

var reSlug = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// slugDoCaso devolve o nome de pasta do caso em saida/casos. O identificador
// do caso vem do manifesto, ou seja, de quem coletou: o que não for letra,
// número, ponto, hífen ou sublinhado é trocado, e nesse caso um pedaço do hash
// do nome original evita que dois casos caiam na mesma pasta.
func slugDoCaso(caso string) string {
	s := reSlug.ReplaceAllString(caso, "_")
	s = strings.TrimLeft(s, ".")
	if len(s) > 80 {
		s = s[:80]
	}
	if s != caso || s == "" {
		h := sha256.Sum256([]byte(caso))
		s += "-" + hex.EncodeToString(h[:4])
	}
	return s
}

// MaquinaDoCaso é o pacote mais recente de uma máquina dentro de um caso.
type MaquinaDoCaso struct {
	Registro
	Pacotes int // quantos pacotes analisados dessa máquina o caso tem
}

// Caso é o retrato de um caso: o que chegou e o que a equipe decidiu.
type Caso struct {
	Nome        string
	Slug        string
	Estado      string
	Responsavel string
	Maquinas    []MaquinaDoCaso
	Pacotes     int
	Risco       int    // o maior entre as máquinas
	Nivel       string // o da máquina de maior risco
	Primeiro    time.Time
	Ultimo      time.Time
	Historico   []EventoCaso // do mais antigo ao mais novo
	Consolidado bool
}

func (c *Central) registrosCopia() []Registro {
	c.regMu.RLock()
	defer c.regMu.RUnlock()
	return append([]Registro(nil), c.registros...)
}

// Casos devolve os casos conhecidos, do que recebeu pacote mais recentemente
// para o mais antigo.
func (c *Central) Casos() []Caso {
	porNome := map[string]*Caso{}
	maquinas := map[string]map[string]*MaquinaDoCaso{}
	for _, r := range c.registrosCopia() {
		if r.Resultado != ResAnalisado || r.Caso == "" {
			continue
		}
		k := porNome[r.Caso]
		if k == nil {
			k = &Caso{Nome: r.Caso, Slug: slugDoCaso(r.Caso), Estado: EstadoNovo, Primeiro: r.Quando}
			porNome[r.Caso], maquinas[r.Caso] = k, map[string]*MaquinaDoCaso{}
		}
		k.Pacotes++
		k.Ultimo = r.Quando
		h := strings.ToLower(r.Host)
		m := maquinas[r.Caso][h]
		if m == nil {
			m = &MaquinaDoCaso{}
			maquinas[r.Caso][h] = m
		}
		m.Registro, m.Pacotes = r, m.Pacotes+1
	}
	c.casosMu.Lock()
	for _, e := range c.eventos {
		k := porNome[e.Caso]
		if k == nil {
			continue
		}
		k.Historico = append(k.Historico, e)
		switch e.Tipo {
		case TipoEstado:
			k.Estado = e.Valor
		case TipoResponsavel:
			k.Responsavel = e.Valor
		}
	}
	c.casosMu.Unlock()
	out := make([]Caso, 0, len(porNome))
	for nome, k := range porNome {
		for _, m := range maquinas[nome] {
			k.Maquinas = append(k.Maquinas, *m)
			if m.Risco >= k.Risco {
				k.Risco, k.Nivel = m.Risco, m.Nivel
			}
		}
		sort.Slice(k.Maquinas, func(i, j int) bool {
			a, b := k.Maquinas[i], k.Maquinas[j]
			if a.Risco != b.Risco {
				return a.Risco > b.Risco
			}
			return strings.ToLower(a.Host) < strings.ToLower(b.Host)
		})
		_, err := os.Stat(filepath.Join(c.Saida(), "casos", k.Slug, "consolidado", "consolidado.html"))
		k.Consolidado = err == nil
		out = append(out, *k)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Ultimo.Equal(out[j].Ultimo) {
			return out[i].Ultimo.After(out[j].Ultimo)
		}
		return out[i].Nome < out[j].Nome
	})
	return out
}

// casoPeloSlug acha o caso a partir do nome de pasta usado no painel.
func (c *Central) casoPeloSlug(slug string) (Caso, bool) {
	for _, k := range c.Casos() {
		if k.Slug == slug {
			return k, true
		}
	}
	return Caso{}, false
}

// ErroDeEntrada marca o que quem anotou pode corrigir (texto vazio, estado
// que não existe), para o painel responder 400 e não 500.
type ErroDeEntrada struct{ msg string }

func (e ErroDeEntrada) Error() string { return e.msg }

func textoLimpo(s string, max int, multilinha bool) (string, error) {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	if !utf8.ValidString(s) {
		return "", ErroDeEntrada{"texto com codificação inválida"}
	}
	for _, r := range s {
		if r < 0x20 && !(multilinha && (r == '\n' || r == '\t')) || r == 0x7f {
			return "", ErroDeEntrada{"texto com caractere de controle"}
		}
	}
	if utf8.RuneCountInString(s) > max {
		return "", ErroDeEntrada{fmt.Sprintf("texto longo demais (máximo de %d caracteres)", max)}
	}
	return s, nil
}

// AnotarCaso registra uma decisão da equipe sobre um caso: mudança de estado,
// responsável ou anotação. Só acrescenta a casos.jsonl e refaz a página.
func (c *Central) AnotarCaso(caso, autor, tipo, valor string) error {
	achou := false
	for _, r := range c.registrosCopia() {
		if r.Resultado == ResAnalisado && r.Caso == caso {
			achou = true
			break
		}
	}
	if !achou || caso == "" {
		return ErroDeEntrada{"caso desconhecido"}
	}
	var err error
	switch tipo {
	case TipoEstado:
		if valor != EstadoNovo && valor != EstadoEmAnalise && valor != EstadoEncerrado {
			return ErroDeEntrada{"estado desconhecido (use novo, em análise ou encerrado)"}
		}
	case TipoResponsavel:
		valor, err = textoLimpo(valor, maxResponsavel, false)
	case TipoAnotacao:
		if valor, err = textoLimpo(valor, maxAnotacao, true); err == nil && valor == "" {
			err = ErroDeEntrada{"anotação vazia"}
		}
	default:
		return ErroDeEntrada{"tipo de registro desconhecido"}
	}
	if err != nil {
		return err
	}
	if autor, err = textoLimpo(autor, maxResponsavel, false); err != nil || autor == "" {
		autor = "equipe"
	}
	e := EventoCaso{Quando: c.cfg.Agora().UTC(), Caso: caso, Autor: autor, Tipo: tipo, Valor: valor}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	c.casosMu.Lock()
	f, err := os.OpenFile(c.arqCasos(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err == nil {
		if _, err = f.Write(append(b, '\n')); err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err == nil {
		c.eventos = append(c.eventos, e)
	}
	c.casosMu.Unlock()
	if err != nil {
		return fmt.Errorf("casos.jsonl não gravado: %w", err)
	}
	c.cfg.Log("caso %s: %s registrado por %s", caso, tipo, autor)
	return c.gravarPaginas()
}

// consolidarCaso refaz o consolidado de um caso (mapa do incidente e linha do
// tempo única) com o pacote mais recente de cada máquina dele.
func (c *Central) consolidarCaso(caso string) {
	var k *Caso
	for _, x := range c.Casos() {
		if x.Nome == caso {
			k = &x
			break
		}
	}
	if k == nil || len(k.Maquinas) < 2 {
		return
	}
	var pacotes []string
	for _, m := range k.Maquinas {
		p := filepath.Join(c.dir("pacotes"), strings.TrimSuffix(m.Arquivo, cifra.Extensao))
		if _, err := os.Stat(p); err == nil {
			pacotes = append(pacotes, p)
		}
	}
	if len(pacotes) < 2 {
		return
	}
	if len(pacotes) > maxConsolidado {
		pacotes = pacotes[:maxConsolidado]
	}
	sort.Strings(pacotes)
	dir := filepath.Join(c.Saida(), "casos", k.Slug, "consolidado")
	cons, err := analysis.Consolidar(pacotes, c.cfg.Analise, c.cfg.Versao, dir, nil)
	if err == nil {
		_, err = cons.Gravar(dir)
	}
	if err != nil {
		c.cfg.Log("consolidado do caso %s não gerado: %v", caso, err)
		return
	}
	c.cfg.Log("consolidado do caso %s refeito com %d máquina(s)", caso, len(pacotes))
}

// gravarPaginas refaz o índice e a página de cada caso. É barato: não
// reanalisa nada, só escreve o que já está no estado.
func (c *Central) gravarPaginas() error {
	c.pagMu.Lock()
	defer c.pagMu.Unlock()
	casos := c.Casos()
	if len(casos) > maxCasosIndice {
		casos = casos[:maxCasosIndice]
	}
	var primeiro error
	for _, k := range casos {
		if err := c.gravarCaso(k); err != nil && primeiro == nil {
			primeiro = err
		}
	}
	if err := c.gravarIndice(casos); err != nil && primeiro == nil {
		primeiro = err
	}
	return primeiro
}

func (c *Central) gravarCaso(k Caso) error {
	dir := filepath.Join(c.Saida(), "casos", k.Slug)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	// do mais novo para o mais antigo, na página
	hist := make([]EventoCaso, 0, len(k.Historico))
	for i := len(k.Historico) - 1; i >= 0; i-- {
		hist = append(hist, k.Historico[i])
	}
	tmp := filepath.Join(dir, ".index.html.tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	err = tplCaso.Execute(f, map[string]any{
		"C": k, "Historico": hist, "Estados": []string{EstadoNovo, EstadoEmAnalise, EstadoEncerrado},
		"Gerado": c.cfg.Agora().UTC(), "Versao": c.cfg.Versao, "MaxAnotacao": maxAnotacao, "MaxResponsavel": maxResponsavel,
		"Estilo": template.HTML(analysis.EstiloHTML()), "Marca": template.HTML(analysis.MarcaHTML()),
	})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "index.html"))
}

var funcsPaginas = template.FuncMap{
	"data": func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format("02/01/2006 15:04") + " UTC"
	},
	"cls": func(nivel string) string {
		return map[string]string{"crítica": "critica", "alta": "alta", "média": "media", "baixa": "baixa", "info": "info"}[nivel]
	},
	"oque": func(tipo string) string {
		return map[string]string{TipoEstado: "mudou o estado para", TipoResponsavel: "definiu o responsável:", TipoAnotacao: "anotou:"}[tipo]
	},
}

var tplCaso = template.Must(template.New("caso").Funcs(funcsPaginas).Parse(`<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Caso {{.C.Nome}} · central de triagem</title>{{.Estilo}}
<style>.card{overflow-x:auto}td a{color:inherit}
form{display:flex;flex-wrap:wrap;gap:8px;align-items:flex-end;margin:10px 0 0}
label{font:600 11px var(--mono);text-transform:uppercase;letter-spacing:.06em;color:var(--mut);display:block}
select,input[type=text],textarea{display:block;padding:7px 9px;border:1px solid var(--regua);border-bottom:2px solid var(--tinta);border-radius:0;background:var(--folha);color:var(--tinta);font:14px var(--sans);margin-top:3px}
textarea{width:100%;min-height:90px;resize:vertical}form .larga{flex:1 1 100%}
button{font:12px var(--mono);border:1px solid var(--tinta);background:none;color:var(--tinta);padding:7px 12px;cursor:pointer}
.nota{border-left:3px solid var(--regua);padding:2px 0 2px 12px;margin:12px 0}.nota p{margin:3px 0;white-space:pre-wrap;overflow-wrap:anywhere}
.nota .qd{font:12px var(--mono);color:var(--mut)}
@media print{form{display:none}}</style></head><body>
<header><div class="topo">{{.Marca}}
  <h1>Caso {{.C.Nome}}</h1>
  <dl class="ficha"><div><dt>Estado</dt><dd>{{.C.Estado}}</dd></div><div><dt>Responsável</dt><dd>{{if .C.Responsavel}}{{.C.Responsavel}}{{else}}ninguém ainda{{end}}</dd></div><div><dt>Máquinas</dt><dd>{{len .C.Maquinas}}</dd></div><div><dt>Maior risco</dt><dd>{{.C.Risco}}</dd></div><div><dt>Último pacote</dt><dd>{{data .C.Ultimo}}</dd></div></dl>
  <nav><a href="../../index.html">Todos os casos e pacotes</a>{{if .C.Consolidado}}<a href="consolidado/consolidado.html">Mapa do incidente e linha do tempo do caso</a>{{end}}</nav>
</div></header><div class="escala"></div>
<main>
<section class="card"><h2>Máquinas do caso</h2>
<p class="ajuda">O pacote mais recente de cada máquina, da de maior risco para a de menor.{{if .C.Consolidado}} O <a href="consolidado/consolidado.html">consolidado do caso</a> cruza as máquinas: mapa do incidente, contas vistas em mais de uma e linha do tempo única.{{else}} Com duas máquinas ou mais, a central gera o consolidado do caso (mapa do incidente e linha do tempo única).{{end}}</p>
<table><thead><tr><th>Máquina</th><th>Sistema</th><th>Coletado em</th><th>Recebido em</th><th>Situação</th><th>Risco</th><th>Conclusão</th><th>Pacotes</th></tr></thead><tbody>
{{range .C.Maquinas}}<tr><td>{{.Host}}</td><td>{{.SO}}</td><td>{{data .Coletado}}</td><td>{{data .Quando}}</td>
<td><span class="sev {{cls .Nivel}}">{{.Nivel}}</span></td><td>{{.Risco}}</td>
<td>{{if .Relatorio}}<a href="../../{{.Relatorio}}">{{.Veredito}}</a>{{else}}{{.Veredito}}{{end}}</td><td>{{.Pacotes}}</td></tr>{{end}}
</tbody></table>
</section>
<section class="card"><h2>Condução do caso</h2>
<p class="ajuda">O que a equipe decide fica registrado com data e autor (o rótulo do token usado) em <code>casos.jsonl</code>, na pasta da central. Os registros só são acrescentados, nunca editados, e não alteram os pacotes nem os relatórios. Os formulários funcionam quando esta página é aberta pelo painel da central, com um token que não seja só de leitura.</p>
<form method="post" action=""><input type="hidden" name="acao" value="estado">
  <label>Estado<select name="valor">{{range .Estados}}<option{{if eq . $.C.Estado}} selected{{end}}>{{.}}</option>{{end}}</select></label><button>mudar estado</button></form>
<form method="post" action=""><input type="hidden" name="acao" value="responsavel">
  <label>Responsável<input type="text" name="valor" maxlength="{{.MaxResponsavel}}" value="{{.C.Responsavel}}"></label><button>definir responsável</button></form>
<form method="post" action=""><input type="hidden" name="acao" value="anotacao">
  <label class="larga">Anotação<textarea name="valor" maxlength="{{.MaxAnotacao}}" required></textarea></label><button>anotar</button></form>
</section>
<section class="card"><h2>Histórico ({{len .Historico}})</h2>
{{if not .Historico}}<p>Nenhum registro ainda.</p>{{end}}
{{range .Historico}}<div class="nota"><div class="qd">{{data .Quando}} · {{.Autor}} {{oque .Tipo}}</div><p>{{if .Valor}}{{.Valor}}{{else}}(vazio){{end}}</p></div>{{end}}
</section>
</main>
<footer>pentefino-forense {{.Versao}} · central · página gerada em {{data .Gerado}}</footer>
</body></html>
`))
