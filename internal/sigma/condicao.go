package sigma

import (
	"fmt"
	"path"
	"strings"
)

// no é um nó da árvore da condição.
type no interface {
	avaliar(r *Regra, ev *Registro) bool
}

type noRef string
type noE []no
type noOu []no
type noNao struct{ x no }

func (n noRef) avaliar(r *Regra, ev *Registro) bool { return r.sels[string(n)].casa(ev) }
func (n noE) avaliar(r *Regra, ev *Registro) bool {
	for _, x := range n {
		if !x.avaliar(r, ev) {
			return false
		}
	}
	return true
}
func (n noOu) avaliar(r *Regra, ev *Registro) bool {
	for _, x := range n {
		if x.avaliar(r, ev) {
			return true
		}
	}
	return false
}
func (n noNao) avaliar(r *Regra, ev *Registro) bool { return !n.x.avaliar(r, ev) }

type analisador struct {
	toks  []string
	i     int
	nomes []string
}

func tokenizar(s string) []string {
	s = strings.NewReplacer("(", " ( ", ")", " ) ").Replace(s)
	return strings.Fields(s)
}

// analisarCondicao compila a condição; nomes são as seleções declaradas.
func analisarCondicao(s string, nomes []string) (no, error) {
	if strings.Contains(s, "|") {
		return nil, fmt.Errorf("agregação: %w", ErrNaoSuportada)
	}
	a := &analisador{toks: tokenizar(s), nomes: nomes}
	n, err := a.ou()
	if err != nil {
		return nil, err
	}
	if a.i != len(a.toks) {
		return nil, fmt.Errorf("token inesperado %q", a.toks[a.i])
	}
	return n, nil
}

func (a *analisador) prox() string {
	if a.i < len(a.toks) {
		return strings.ToLower(a.toks[a.i])
	}
	return ""
}

func (a *analisador) ou() (no, error) {
	x, err := a.e()
	if err != nil {
		return nil, err
	}
	lista := noOu{x}
	for a.prox() == "or" {
		a.i++
		y, err := a.e()
		if err != nil {
			return nil, err
		}
		lista = append(lista, y)
	}
	if len(lista) == 1 {
		return x, nil
	}
	return lista, nil
}

func (a *analisador) e() (no, error) {
	x, err := a.unario()
	if err != nil {
		return nil, err
	}
	lista := noE{x}
	for a.prox() == "and" {
		a.i++
		y, err := a.unario()
		if err != nil {
			return nil, err
		}
		lista = append(lista, y)
	}
	if len(lista) == 1 {
		return x, nil
	}
	return lista, nil
}

func (a *analisador) unario() (no, error) {
	switch t := a.prox(); t {
	case "":
		return nil, fmt.Errorf("condição incompleta")
	case "not":
		a.i++
		x, err := a.unario()
		if err != nil {
			return nil, err
		}
		return noNao{x}, nil
	case "(":
		a.i++
		x, err := a.ou()
		if err != nil {
			return nil, err
		}
		if a.prox() != ")" {
			return nil, fmt.Errorf("parêntese não fechado")
		}
		a.i++
		return x, nil
	case "1", "all", "any":
		if a.i+2 > len(a.toks)-1 || strings.ToLower(a.toks[a.i+1]) != "of" {
			return nil, fmt.Errorf("quantificador incompleto")
		}
		padrao := a.toks[a.i+2]
		a.i += 3
		var alvo []no
		for _, n := range a.nomes {
			if ok, _ := path.Match(padrao, n); ok || padrao == "them" && !strings.HasPrefix(n, "_") {
				alvo = append(alvo, noRef(n))
			}
		}
		if len(alvo) == 0 {
			return nil, fmt.Errorf("%q não corresponde a nenhuma seleção", padrao)
		}
		if t == "all" {
			return noE(alvo), nil
		}
		return noOu(alvo), nil
	case ")", "and", "or", "of":
		return nil, fmt.Errorf("token inesperado %q", t)
	default:
		nome := a.toks[a.i]
		a.i++
		for _, n := range a.nomes {
			if n == nome {
				return noRef(nome), nil
			}
		}
		return nil, fmt.Errorf("seleção %q não definida", nome)
	}
}
