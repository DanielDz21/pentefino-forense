package analysis

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Exceções da equipe (-excecoes): achados que a equipe já investigou e aceita
// como legítimos no ambiente dela. O achado não é apagado: sai da lista
// principal, da nota de risco e da história, e passa a constar em "Achados
// aceitos pela equipe", com o motivo e quem decidiu. Exceção que some com o
// achado sem deixar rastro seria o jeito mais fácil de esconder um ataque.

// Excecao é uma entrada do arquivo de exceções.
type Excecao struct {
	Regra    string          `yaml:"regra" json:"regra"`
	Quando   CondicaoExcecao `yaml:"quando" json:"quando"`
	Maquinas []string        `yaml:"maquinas" json:"maquinas,omitempty"`
	Motivo   string          `yaml:"motivo" json:"motivo"`
	Autor    string          `yaml:"autor" json:"autor"`
	Validade string          `yaml:"validade" json:"validade,omitempty"` // AAAA-MM-DD, inclusive

	re  *regexp.Regexp
	ate time.Time
}

// CondicaoExcecao diz qual ocorrência do achado é aceita: o texto é procurado
// no título e nas evidências.
type CondicaoExcecao struct {
	Contem string `yaml:"contem" json:"contem,omitempty"`
	Regex  string `yaml:"regex" json:"regex,omitempty"`
}

// Aceito é um achado tirado da lista principal por uma exceção.
type Aceito struct {
	Achado   Achado `json:"achado"`
	Motivo   string `json:"motivo"`
	Autor    string `json:"autor"`
	Validade string `json:"validade,omitempty"`
	Indice   int    `json:"-"` // posição da exceção no arquivo
}

var reIDExcecao = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*(\.\*)?$`)

// CarregarExcecoes lê e valida o arquivo de exceções.
func CarregarExcecoes(caminho string) ([]Excecao, error) {
	info, err := os.Stat(caminho)
	if err != nil {
		return nil, err
	}
	if info.Size() > 4<<20 {
		return nil, fmt.Errorf("%s: arquivo de exceções grande demais", caminho)
	}
	b, err := os.ReadFile(caminho)
	if err != nil {
		return nil, err
	}
	exs, err := lerExcecoes(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", caminho, err)
	}
	return exs, nil
}

func lerExcecoes(b []byte) ([]Excecao, error) {
	var doc struct {
		Excecoes []Excecao `yaml:"excecoes"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(doc.Excecoes) > 2000 {
		return nil, fmt.Errorf("exceções demais (%d); o limite é 2000", len(doc.Excecoes))
	}
	var erros []string
	for i := range doc.Excecoes {
		e := &doc.Excecoes[i]
		falha := func(f string, a ...any) {
			erros = append(erros, fmt.Sprintf("exceção %d (%s): %s", i+1, e.Regra, fmt.Sprintf(f, a...)))
		}
		e.Regra = strings.TrimSpace(e.Regra)
		switch {
		case e.Regra == "":
			falha("falta 'regra': o identificador da regra do achado (está no relatório e no achados.json)")
		case !reIDExcecao.MatchString(e.Regra):
			falha("'regra' inválida: use o identificador exato (lnx.persistencia.cron_caminho) ou um prefixo terminado em .* (sigma.*)")
		}
		tem := 0
		if strings.TrimSpace(e.Quando.Contem) != "" {
			tem++
		}
		if e.Quando.Regex != "" {
			tem++
			re, err := regexp.Compile(e.Quando.Regex)
			if err != nil {
				falha("'quando.regex' inválida: %v", err)
			}
			e.re = re
		}
		if tem != 1 {
			falha("'quando' precisa de exatamente um entre 'contem' e 'regex': a exceção vale para uma ocorrência específica, não para a regra inteira")
		}
		if len(strings.TrimSpace(e.Quando.Contem)) > 0 && len(strings.TrimSpace(e.Quando.Contem)) < 4 {
			falha("'quando.contem' curto demais (mínimo de 4 caracteres)")
		}
		if strings.TrimSpace(e.Motivo) == "" {
			falha("falta 'motivo': por que isto é legítimo (chamado, decisão)")
		}
		if strings.TrimSpace(e.Autor) == "" {
			falha("falta 'autor': quem decidiu")
		}
		for _, m := range e.Maquinas {
			if _, err := path.Match(strings.ToLower(m), ""); err != nil || strings.TrimSpace(m) == "" {
				falha("'maquinas' com padrão inválido: %q", m)
			}
		}
		if e.Validade != "" {
			t, err := time.Parse("2006-01-02", e.Validade)
			if err != nil {
				falha("'validade' deve ser uma data AAAA-MM-DD")
			}
			e.ate = t.Add(24 * time.Hour) // vale até o fim do dia (UTC)
		}
	}
	if len(erros) > 0 {
		return nil, errors.New(strings.Join(erros, "\n"))
	}
	return doc.Excecoes, nil
}

func (e *Excecao) casaRegra(regra string) bool {
	if p, ok := strings.CutSuffix(e.Regra, "*"); ok {
		return strings.HasPrefix(regra, p)
	}
	return regra == e.Regra
}

func (e *Excecao) casaMaquina(host string) bool {
	if len(e.Maquinas) == 0 {
		return true
	}
	host = strings.ToLower(host)
	for _, m := range e.Maquinas {
		if ok, _ := path.Match(strings.ToLower(strings.TrimSpace(m)), host); ok {
			return true
		}
	}
	return false
}

func (e *Excecao) casaAchado(a *Achado) bool {
	textos := []string{a.Titulo}
	for _, ev := range a.Evidencias {
		textos = append(textos, ev.Arquivo+": "+ev.Trecho)
	}
	alvo := strings.ToLower(strings.TrimSpace(e.Quando.Contem))
	for _, t := range textos {
		if e.re != nil {
			if e.re.MatchString(t) {
				return true
			}
		} else if strings.Contains(strings.ToLower(t), alvo) {
			return true
		}
	}
	return false
}

// UsoExcecoes diz, por exceção, quantos achados ela aceitou e se está vencida.
type UsoExcecoes struct {
	Usos     []int
	Vencidas []bool
}

// AplicarExcecoes separa os achados aceitos. Achado de indicador de
// comprometimento (ioc.*) e de reputação maliciosa nunca é aceito por exceção:
// a lista de indicadores é que deve ser corrigida.
func AplicarExcecoes(as []Achado, exs []Excecao, host string, agora time.Time) (ficam []Achado, aceitos []Aceito, uso UsoExcecoes) {
	uso.Usos, uso.Vencidas = make([]int, len(exs)), make([]bool, len(exs))
	for i := range exs {
		uso.Vencidas[i] = !exs[i].ate.IsZero() && agora.After(exs[i].ate)
	}
	for _, a := range as {
		aceito := false
		if !strings.HasPrefix(a.Regra, "ioc.") && !a.Malicioso {
			for i := range exs {
				e := &exs[i]
				if uso.Vencidas[i] || !e.casaRegra(a.Regra) || !e.casaMaquina(host) || !e.casaAchado(&a) {
					continue
				}
				uso.Usos[i]++
				aceitos = append(aceitos, Aceito{Achado: a, Motivo: e.Motivo, Autor: e.Autor, Validade: e.Validade, Indice: i})
				aceito = true
				break
			}
		}
		if !aceito {
			ficam = append(ficam, a)
		}
	}
	return ficam, aceitos, uso
}
