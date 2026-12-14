package memoria

import (
	"bufio"
	"errors"
	"io"
	"strconv"
	"strings"
)

// Simbolos são os endereços dos símbolos do kernel, de /proc/kallsyms.
type Simbolos map[string]uint64

// LerKallsyms lê /proc/kallsyms ("endereço tipo nome [módulo]"). Só os
// símbolos do próprio kernel entram; os de módulos ficam de fora. Se todos
// os endereços vierem zerados (arquivo lido sem privilégio), devolve erro.
func LerKallsyms(r io.Reader) (Simbolos, error) {
	s := Simbolos{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	linhas := 0
	for sc.Scan() {
		linhas++
		c := strings.Fields(sc.Text())
		if len(c) < 3 || len(c) > 3 { // com módulo: quarto campo
			continue
		}
		v, err := strconv.ParseUint(c[0], 16, 64)
		if err != nil || v == 0 {
			continue
		}
		if _, repetido := s[c[2]]; !repetido {
			s[c[2]] = v
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(s) == 0 {
		if linhas > 0 {
			return nil, errors.New("o kallsyms veio com os endereços zerados: ele precisa ser lido como root (e com kptr_restrict diferente de 2)")
		}
		return nil, errors.New("kallsyms vazio")
	}
	return s, nil
}
