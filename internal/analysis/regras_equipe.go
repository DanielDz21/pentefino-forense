package analysis

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Regras de achado da equipe: detecções próprias escritas em YAML, sem mexer
// no código. Cada regra aponta arquivos do pacote, diz como lê-los (linhas,
// CSV ou JSON por linha) e que condições um registro precisa cumprir. O
// formato está em docs/REGRAS.md.

// RegraEquipe é uma regra de achado declarada em YAML.
type RegraEquipe struct {
	ID           string         `yaml:"id"`
	Titulo       string         `yaml:"titulo"`
	Severidade   string         `yaml:"severidade"`
	Tecnica      string         `yaml:"tecnica,omitempty"`
	Categoria    string         `yaml:"categoria,omitempty"`
	SO           string         `yaml:"so,omitempty"` // windows, linux ou vazio (os dois)
	Onde         listaDeTextos  `yaml:"onde"`
	Formato      string         `yaml:"formato,omitempty"` // linhas (padrão), csv ou jsonl
	Quando       CondicoesRegra `yaml:"quando"`
	Exceto       []Condicao     `yaml:"exceto,omitempty"`
	Explicacao   string         `yaml:"explicacao"`
	Recomendacao string         `yaml:"recomendacao"`

	Fonte string     `yaml:"-"` // arquivo de onde a regra veio
	sev   Severidade `yaml:"-"`
}

// CondicoesRegra junta as condições: todas precisam valer e, se houver
// "qualquer", ao menos uma delas.
type CondicoesRegra struct {
	Todas    []Condicao `yaml:"todas,omitempty"`
	Qualquer []Condicao `yaml:"qualquer,omitempty"`
}

// Condicao compara um campo do registro. Exatamente um operador por condição.
// "contem" e "igual" não diferenciam maiúsculas; "regex" segue a sintaxe RE2
// do Go (use (?i) para ignorar maiúsculas).
type Condicao struct {
	Campo   string `yaml:"campo"`
	Contem  string `yaml:"contem,omitempty"`
	Igual   string `yaml:"igual,omitempty"`
	Regex   string `yaml:"regex,omitempty"`
	Ausente bool   `yaml:"ausente,omitempty"` // o campo não existe ou está vazio

	re *regexp.Regexp
}

// listaDeTextos aceita no YAML tanto um texto quanto uma lista.
type listaDeTextos []string

func (l *listaDeTextos) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*l = []string{n.Value}
		return nil
	}
	var v []string
	if err := n.Decode(&v); err != nil {
		return err
	}
	*l = v
	return nil
}

const (
	maxRegrasEquipe     = 2000
	maxEvidenciasEquipe = 10
	maxTamanhoRegex     = 2000
)

var (
	reIDRegra        = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{2,79}$`)
	reTecnica        = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	prefixosProprios = []string{"lnx.", "win.", "sigma.", "ioc.", "base.", "nav.", "yara.", "web."}
	severidades      = map[string]Severidade{"info": Info, "baixa": Baixa, "media": Media, "média": Media, "alta": Alta, "critica": Critica, "crítica": Critica}
)

// CarregarRegrasEquipe lê todos os .yaml e .yml da pasta. Qualquer regra
// inválida invalida a carga: regra que não roda em silêncio é pior que erro.
func CarregarRegrasEquipe(pasta string) ([]RegraEquipe, error) {
	var arqs []string
	for _, pad := range []string{"*.yaml", "*.yml"} {
		m, _ := filepath.Glob(filepath.Join(pasta, pad))
		arqs = append(arqs, m...)
	}
	sort.Strings(arqs)
	if len(arqs) == 0 {
		return nil, fmt.Errorf("nenhum arquivo .yaml ou .yml em %s", pasta)
	}
	var todas []RegraEquipe
	vistos := map[string]string{}
	var erros []string
	for _, arq := range arqs {
		b, err := os.ReadFile(arq)
		if err != nil {
			return nil, err
		}
		rs, err := lerRegrasEquipe(b)
		if err != nil {
			erros = append(erros, fmt.Sprintf("%s: %v", filepath.Base(arq), err))
			continue
		}
		for i := range rs {
			rs[i].Fonte = filepath.Base(arq)
			if outro, ok := vistos[rs[i].ID]; ok {
				erros = append(erros, fmt.Sprintf("%s: id %q repetido (já está em %s)", rs[i].Fonte, rs[i].ID, outro))
			}
			vistos[rs[i].ID] = rs[i].Fonte
		}
		todas = append(todas, rs...)
	}
	if len(todas) > maxRegrasEquipe {
		erros = append(erros, fmt.Sprintf("%d regras: o limite é %d", len(todas), maxRegrasEquipe))
	}
	if len(erros) > 0 {
		return nil, errors.New(strings.Join(erros, "\n"))
	}
	return todas, nil
}

// lerRegrasEquipe interpreta e valida o conteúdo de um arquivo de regras.
func lerRegrasEquipe(b []byte) ([]RegraEquipe, error) {
	var doc struct {
		Regras []RegraEquipe `yaml:"regras"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true) // campo com nome errado é erro, não é ignorado
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	if len(doc.Regras) == 0 {
		return nil, errors.New("o arquivo não tem a chave \"regras\" com ao menos uma regra")
	}
	var erros []string
	for i := range doc.Regras {
		if err := doc.Regras[i].validar(); err != nil {
			nome := doc.Regras[i].ID
			if nome == "" {
				nome = fmt.Sprintf("regra nº %d", i+1)
			}
			erros = append(erros, fmt.Sprintf("%s: %v", nome, err))
		}
	}
	if len(erros) > 0 {
		return nil, errors.New(strings.Join(erros, "; "))
	}
	return doc.Regras, nil
}

func (r *RegraEquipe) validar() error {
	var e []string
	if !reIDRegra.MatchString(r.ID) {
		e = append(e, "id precisa ter de 3 a 80 caracteres entre a-z, 0-9, ponto, hífen e sublinhado")
	}
	for _, p := range prefixosProprios {
		if strings.HasPrefix(r.ID, p) {
			e = append(e, fmt.Sprintf("o prefixo %q é das regras da ferramenta; use, por exemplo, \"equipe.\"", p))
		}
	}
	if strings.TrimSpace(r.Titulo) == "" {
		e = append(e, "falta o titulo")
	}
	sev, ok := severidades[strings.ToLower(r.Severidade)]
	if !ok {
		e = append(e, fmt.Sprintf("severidade %q inválida (info, baixa, media, alta ou critica)", r.Severidade))
	}
	r.sev = sev
	if r.Tecnica != "" && !reTecnica.MatchString(r.Tecnica) {
		e = append(e, fmt.Sprintf("tecnica %q não tem o formato do MITRE ATT&CK (T1234 ou T1234.001)", r.Tecnica))
	}
	if r.SO != "" && r.SO != "windows" && r.SO != "linux" {
		e = append(e, fmt.Sprintf("so %q inválido (windows, linux ou vazio)", r.SO))
	}
	if len(r.Onde) == 0 {
		e = append(e, "falta \"onde\": o arquivo (ou os arquivos) do pacote a examinar")
	}
	for _, o := range r.Onde {
		if _, err := path.Match(o, "x"); err != nil || strings.TrimSpace(o) == "" {
			e = append(e, fmt.Sprintf("padrão de arquivo inválido em \"onde\": %q", o))
		}
	}
	switch r.Formato {
	case "":
		r.Formato = "linhas"
	case "linhas", "csv", "jsonl":
	default:
		e = append(e, fmt.Sprintf("formato %q inválido (linhas, csv ou jsonl)", r.Formato))
	}
	if len(r.Quando.Todas)+len(r.Quando.Qualquer) == 0 {
		e = append(e, "falta \"quando\" com ao menos uma condição em \"todas\" ou \"qualquer\"")
	}
	for _, grupo := range [][]Condicao{r.Quando.Todas, r.Quando.Qualquer, r.Exceto} {
		for i := range grupo {
			if err := grupo[i].validar(r.Formato); err != nil {
				e = append(e, err.Error())
			}
		}
	}
	if strings.TrimSpace(r.Explicacao) == "" || strings.TrimSpace(r.Recomendacao) == "" {
		e = append(e, "faltam \"explicacao\" e \"recomendacao\": quem lê o relatório precisa saber o que significa e o que fazer")
	}
	if len(e) > 0 {
		return errors.New(strings.Join(e, "; "))
	}
	return nil
}

func (c *Condicao) validar(formato string) error {
	if strings.TrimSpace(c.Campo) == "" {
		return errors.New("condição sem \"campo\"")
	}
	if formato == "linhas" && c.Campo != "linha" {
		return fmt.Errorf("no formato linhas o único campo é \"linha\" (veio %q)", c.Campo)
	}
	n := 0
	for _, usado := range []bool{c.Contem != "", c.Igual != "", c.Regex != "", c.Ausente} {
		if usado {
			n++
		}
	}
	if n != 1 {
		return fmt.Errorf("a condição do campo %q precisa de exatamente um entre contem, igual, regex e ausente", c.Campo)
	}
	if c.Regex != "" {
		if len(c.Regex) > maxTamanhoRegex {
			return fmt.Errorf("regex do campo %q passa de %d caracteres", c.Campo, maxTamanhoRegex)
		}
		re, err := regexp.Compile(c.Regex)
		if err != nil {
			return fmt.Errorf("regex do campo %q: %v", c.Campo, err)
		}
		c.re = re
	}
	return nil
}

func (c *Condicao) vale(reg map[string]string) bool {
	v := reg[c.Campo]
	switch {
	case c.Ausente:
		return strings.TrimSpace(v) == ""
	case c.Contem != "":
		return strings.Contains(strings.ToLower(v), strings.ToLower(c.Contem))
	case c.Igual != "":
		return strings.EqualFold(strings.TrimSpace(v), c.Igual)
	case c.re != nil:
		return c.re.MatchString(v)
	}
	return false
}

func (r *RegraEquipe) casa(reg map[string]string) bool {
	for i := range r.Quando.Todas {
		if !r.Quando.Todas[i].vale(reg) {
			return false
		}
	}
	if len(r.Quando.Qualquer) > 0 {
		alguma := false
		for i := range r.Quando.Qualquer {
			if r.Quando.Qualquer[i].vale(reg) {
				alguma = true
				break
			}
		}
		if !alguma {
			return false
		}
	}
	for i := range r.Exceto {
		if r.Exceto[i].vale(reg) {
			return false
		}
	}
	return true
}

// registros entrega os registros de um arquivo no formato da regra. Todo
// registro tem o campo "linha", com o texto original.
func (r *RegraEquipe) registros(c *Coleta, arq string, fn func(map[string]string)) {
	switch r.Formato {
	case "csv":
		for _, linha := range c.CSV(arq) {
			reg := make(map[string]string, len(linha)+1)
			var partes []string
			for k, v := range linha {
				reg[k] = v
			}
			chaves := make([]string, 0, len(linha))
			for k := range linha {
				chaves = append(chaves, k)
			}
			sort.Strings(chaves)
			for _, k := range chaves {
				if linha[k] != "" {
					partes = append(partes, k+"="+linha[k])
				}
			}
			reg["linha"] = strings.Join(partes, " ")
			fn(reg)
		}
	case "jsonl":
		for _, l := range c.Linhas(arq) {
			if strings.TrimSpace(l) == "" {
				continue
			}
			var obj map[string]any
			if json.Unmarshal([]byte(l), &obj) != nil {
				continue
			}
			reg := map[string]string{}
			achatar("", obj, reg, 0)
			reg["linha"] = l
			fn(reg)
		}
	default:
		for _, l := range c.Linhas(arq) {
			if strings.TrimSpace(l) != "" {
				fn(map[string]string{"linha": l})
			}
		}
	}
}

// achatar transforma o objeto JSON em campos "a.b.c"; listas viram texto.
func achatar(prefixo string, v any, out map[string]string, nivel int) {
	if nivel > 8 {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		for k, f := range x {
			nome := k
			if prefixo != "" {
				nome = prefixo + "." + k
			}
			achatar(nome, f, out, nivel+1)
		}
	case string:
		out[prefixo] = x
	case nil:
	default:
		b, _ := json.Marshal(x)
		out[prefixo] = string(b)
	}
}

// AplicarRegrasEquipe roda as regras sobre a coleta. Cada regra gera no
// máximo um achado, com as primeiras evidências e a contagem das ocorrências.
func AplicarRegrasEquipe(c *Coleta, regras []RegraEquipe) []Achado {
	var as []Achado
	for i := range regras {
		r := &regras[i]
		if r.SO != "" && r.SO != c.SO() {
			continue
		}
		var evs []Evidencia
		total := 0
		for _, pad := range r.Onde {
			for _, arq := range c.Arquivos(pad) {
				r.registros(c, arq, func(reg map[string]string) {
					if !r.casa(reg) {
						return
					}
					total++
					if len(evs) < maxEvidenciasEquipe {
						evs = append(evs, Evidencia{Arquivo: arq, Trecho: strings.TrimSpace(reg["linha"])})
					}
				})
			}
		}
		if total == 0 {
			continue
		}
		titulo := r.Titulo
		if total > 1 {
			titulo += fmt.Sprintf(" (%d ocorrências)", total)
		}
		cat := r.Categoria
		if cat == "" {
			cat = "equipe"
		}
		a := novo(r.ID, r.sev, cat, r.Tecnica, titulo, strings.TrimSpace(r.Explicacao)+" (Regra da equipe, de "+r.Fonte+".)", strings.TrimSpace(r.Recomendacao)).chave("equipe|" + r.ID)
		for _, e := range evs {
			a = a.com(e.Arquivo, e.Trecho)
		}
		if total > len(evs) {
			a = a.com(evs[0].Arquivo, fmt.Sprintf("... e mais %d ocorrência(s)", total-len(evs)))
		}
		as = append(as, a)
	}
	return as
}
