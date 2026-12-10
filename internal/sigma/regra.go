// Package sigma avalia regras de detecção no formato Sigma
// (https://sigmahq.io) sobre eventos de log do Windows já interpretados.
//
// Suporta o subconjunto usado pela grande maioria das regras do SigmaHQ:
// seleções em mapa ou lista, buscas por palavra-chave, curingas * e ?,
// modificadores contains, startswith, endswith, all, re (com i, m, s),
// windash, cidr, base64, base64offset, exists, fieldref, lt/lte/gt/gte e
// condições com and/or/not, parênteses, "1 of" e "all of". Regras com
// agregações (count, near) ou recursos desconhecidos são recusadas na
// carga, com o motivo, em vez de serem avaliadas de forma errada.
package sigma

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Regra é uma regra Sigma compilada.
type Regra struct {
	Titulo      string
	ID          string
	Status      string
	Descricao   string
	Autor       string
	Referencias []string
	Nivel       string
	Tags        []string
	FalsosPos   []string
	Arquivo     string // origem (caminho dentro do pacote ou do diretório)

	Produto, Categoria, Servico string

	fontes map[string][]int // canal (minúsculo) -> EventIDs implícitos (nil = todos); vazio = qualquer canal
	cond   no
	sels   map[string]*selecao
}

type regraYAML struct {
	Title          string    `yaml:"title"`
	ID             string    `yaml:"id"`
	Status         string    `yaml:"status"`
	Description    string    `yaml:"description"`
	Author         string    `yaml:"author"`
	References     []string  `yaml:"references"`
	Level          string    `yaml:"level"`
	Tags           []string  `yaml:"tags"`
	FalsePositives []string  `yaml:"falsepositives"`
	Logsource      fonteYAML `yaml:"logsource"`
	Detection      yaml.Node `yaml:"detection"`
}

type fonteYAML struct {
	Product  string `yaml:"product"`
	Category string `yaml:"category"`
	Service  string `yaml:"service"`
}

// ErrNaoSuportada indica uma regra válida que usa recurso não implementado.
var ErrNaoSuportada = errors.New("recurso Sigma não suportado")

// Compilar interpreta o YAML de uma regra.
func Compilar(dados []byte, arquivo string) (*Regra, error) {
	var y regraYAML
	if err := yaml.Unmarshal(dados, &y); err != nil {
		return nil, fmt.Errorf("%s: YAML inválido: %w", arquivo, err)
	}
	if y.Title == "" || y.Detection.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: regra sem title ou detection", arquivo)
	}
	r := &Regra{
		Titulo: y.Title, ID: y.ID, Status: y.Status, Descricao: strings.TrimSpace(y.Description),
		Autor: y.Author, Referencias: y.References, Nivel: strings.ToLower(y.Level), Tags: y.Tags,
		FalsosPos: y.FalsePositives, Arquivo: arquivo,
		Produto: strings.ToLower(y.Logsource.Product), Categoria: strings.ToLower(y.Logsource.Category),
		Servico: strings.ToLower(y.Logsource.Service), sels: map[string]*selecao{},
	}
	if r.Produto != "" && r.Produto != "windows" {
		return nil, fmt.Errorf("%s: produto %q: %w", arquivo, r.Produto, ErrNaoSuportada)
	}
	var err error
	if r.fontes, err = mapearFonte(r.Categoria, r.Servico); err != nil {
		return nil, fmt.Errorf("%s: %w", arquivo, err)
	}
	var condicoes []string
	d := y.Detection.Content
	for i := 0; i+1 < len(d); i += 2 {
		nome, val := d[i].Value, d[i+1]
		switch nome {
		case "condition":
			switch val.Kind {
			case yaml.ScalarNode:
				condicoes = append(condicoes, val.Value)
			case yaml.SequenceNode:
				for _, c := range val.Content {
					condicoes = append(condicoes, c.Value)
				}
			}
		case "timeframe":
			return nil, fmt.Errorf("%s: timeframe: %w", arquivo, ErrNaoSuportada)
		default:
			s, err := compilarSelecao(val)
			if err != nil {
				return nil, fmt.Errorf("%s: seleção %q: %w", arquivo, nome, err)
			}
			r.sels[nome] = s
		}
	}
	if len(condicoes) != 1 {
		return nil, fmt.Errorf("%s: esperada uma condição, há %d: %w", arquivo, len(condicoes), ErrNaoSuportada)
	}
	nomes := make([]string, 0, len(r.sels))
	for n := range r.sels {
		nomes = append(nomes, n)
	}
	sort.Strings(nomes)
	if r.cond, err = analisarCondicao(condicoes[0], nomes); err != nil {
		return nil, fmt.Errorf("%s: condição %q: %w", arquivo, condicoes[0], err)
	}
	return r, nil
}

// Tecnicas devolve os IDs MITRE ATT&CK das tags (ex.: T1059.001).
func (r *Regra) Tecnicas() []string {
	var out []string
	for _, t := range r.Tags {
		t = strings.ToLower(t)
		if strings.HasPrefix(t, "attack.t") && len(t) > 8 && t[8] >= '0' && t[8] <= '9' {
			out = append(out, strings.ToUpper(t[7:]))
		}
	}
	return out
}

// Taticas devolve as táticas ATT&CK das tags (ex.: execution).
func (r *Regra) Taticas() []string {
	var out []string
	for _, t := range r.Tags {
		t = strings.ToLower(t)
		if strings.HasPrefix(t, "attack.") && !(len(t) > 8 && t[7] == 't' && t[8] >= '0' && t[8] <= '9') &&
			!(len(t) > 8 && (t[7] == 'g' || t[7] == 's') && t[8] >= '0' && t[8] <= '9') {
			out = append(out, t[7:])
		}
	}
	return out
}
