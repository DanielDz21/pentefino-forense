package analysis

import (
	"fmt"
	"sort"
)

// Risco resume a gravidade da máquina numa nota de 0 a 100, com a conta
// explicada, para priorizar equipamentos numa triagem com vários hosts.
type Risco struct {
	Pontuacao   int      `json:"pontuacao"`
	Faixa       string   `json:"faixa"` // baixo, moderado, alto, crítico
	Componentes []string `json:"componentes"`
	Taticas     []string `json:"categorias_envolvidas,omitempty"`
}

var pesoRisco = map[Severidade]int{Critica: 35, Alta: 12, Media: 4, Baixa: 1}

// CalcularRisco soma pesos por achado (crítico 35, alto 12, médio 4,
// baixo 1), acrescenta 5 pontos por categoria de ataque distinta além da
// primeira (até 20) e limita a 100. A faixa nunca fica abaixo do que o
// achado mais grave indica: crítico ≥ 70, alto ≥ 40, médio ≥ 15.
func CalcularRisco(as []Achado, integro bool) Risco {
	var r Risco
	qtd := map[Severidade]int{}
	cats := map[string]bool{}
	pior := Info
	soma := 0
	for _, a := range as {
		if a.NaLinhaBase {
			continue
		}
		qtd[a.Severidade]++
		soma += pesoRisco[a.Severidade]
		if a.Severidade >= Media && a.Categoria != "" {
			cats[a.Categoria] = true
		}
		pior = max(pior, a.Severidade)
	}
	for _, s := range []Severidade{Critica, Alta, Media, Baixa} {
		if qtd[s] > 0 {
			r.Componentes = append(r.Componentes, fmt.Sprintf("%d achado(s) %s × %d = %d", qtd[s], s, pesoRisco[s], qtd[s]*pesoRisco[s]))
		}
	}
	for c := range cats {
		r.Taticas = append(r.Taticas, c)
	}
	sort.Strings(r.Taticas)
	if n := len(cats) - 1; n > 0 {
		b := min(5*n, 20)
		soma += b
		r.Componentes = append(r.Componentes, fmt.Sprintf("%d categorias de ataque diferentes: +%d", len(cats), b))
	}
	if !integro {
		soma += 10
		r.Componentes = append(r.Componentes, "coleta com divergência de integridade: +10")
	}
	piso := map[Severidade]int{Critica: 70, Alta: 40, Media: 15}[pior]
	if soma < piso {
		r.Componentes = append(r.Componentes, fmt.Sprintf("mínimo para quem tem achado %s: %d", pior, piso))
		soma = piso
	}
	r.Pontuacao = min(soma, 100)
	switch {
	case r.Pontuacao >= 70:
		r.Faixa = "crítico"
	case r.Pontuacao >= 40:
		r.Faixa = "alto"
	case r.Pontuacao >= 15:
		r.Faixa = "moderado"
	default:
		r.Faixa = "baixo"
	}
	if len(r.Componentes) == 0 {
		r.Componentes = []string{"nenhum achado"}
	}
	return r
}
