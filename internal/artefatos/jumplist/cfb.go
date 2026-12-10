package jumplist

import (
	"bytes"
	"encoding/binary"
	"errors"
	"unicode/utf16"
)

// Leitor mínimo do formato Compound File Binary (OLE2, MS-CFB), o contêiner
// das Jump Lists automáticas: devolve os streams pelo nome.

var assinaturaCFB = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}

const (
	fimCadeia   = 0xFFFFFFFE
	setorLivre  = 0xFFFFFFFF
	maxStream   = 64 << 20
	maxEntradas = 100000
)

type fluxo struct {
	nome  string
	dados []byte
}

type cfb struct {
	b          []byte
	tamSetor   int
	tamMini    int
	corteMini  uint32
	fat        []uint32
	miniFAT    []uint32
	miniStream []byte
}

var errCFB = errors.New("contêiner OLE inválido ou corrompido")

func (c *cfb) setor(n uint32) ([]byte, bool) {
	ini := (int64(n) + 1) * int64(c.tamSetor)
	if n >= fimCadeia-1 || ini+int64(c.tamSetor) > int64(len(c.b)) {
		// último setor pode vir cortado; aceita o que houver
		if n < fimCadeia-1 && ini < int64(len(c.b)) {
			return c.b[ini:], true
		}
		return nil, false
	}
	return c.b[ini : ini+int64(c.tamSetor)], true
}

// cadeia junta os setores de uma cadeia da FAT até o tamanho pedido
// (tam < 0 lê a cadeia inteira).
func (c *cfb) cadeia(ini uint32, tam int64) ([]byte, error) {
	var out []byte
	visto := 0
	for s := ini; s != fimCadeia && s != setorLivre; {
		d, ok := c.setor(s)
		if !ok {
			return nil, errCFB
		}
		out = append(out, d...)
		if tam >= 0 && int64(len(out)) >= tam {
			break
		}
		if int(s) >= len(c.fat) {
			return nil, errCFB
		}
		s = c.fat[s]
		// Uma cadeia válida não passa pelo mesmo setor duas vezes.
		if visto++; visto > len(c.b)/c.tamSetor || len(out) > maxStream {
			return nil, errCFB
		}
	}
	if tam >= 0 {
		if int64(len(out)) < tam {
			return nil, errCFB
		}
		out = out[:tam]
	}
	return out, nil
}

func (c *cfb) cadeiaMini(ini uint32, tam int64) ([]byte, error) {
	var out []byte
	visto := 0
	for s := ini; s != fimCadeia && s != setorLivre && int64(len(out)) < tam; {
		p := int64(s) * int64(c.tamMini)
		if p+int64(c.tamMini) > int64(len(c.miniStream)) || int(s) >= len(c.miniFAT) {
			return nil, errCFB
		}
		out = append(out, c.miniStream[p:p+int64(c.tamMini)]...)
		s = c.miniFAT[s]
		if visto++; visto > len(c.miniFAT) {
			return nil, errCFB
		}
	}
	if int64(len(out)) < tam {
		return nil, errCFB
	}
	return out[:tam], nil
}

func u32s(b []byte) []uint32 {
	out := make([]uint32, len(b)/4)
	for i := range out {
		out[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	return out
}

// lerCFB devolve os streams do contêiner, na ordem do diretório, e o número
// de entradas do diretório (incluindo a raiz).
func lerCFB(b []byte) ([]fluxo, int, error) {
	if len(b) < 512 || !bytes.Equal(b[:8], assinaturaCFB) {
		return nil, 0, errors.New("não é um contêiner OLE (assinatura inválida)")
	}
	le := binary.LittleEndian
	exp, expMini := le.Uint16(b[30:]), le.Uint16(b[32:])
	if (exp != 9 && exp != 12) || expMini != 6 {
		return nil, 0, errCFB
	}
	c := &cfb{b: b, tamSetor: 1 << exp, tamMini: 1 << expMini, corteMini: le.Uint32(b[56:])}
	if len(b) < c.tamSetor {
		return nil, 0, errCFB
	}
	// DIFAT: 109 entradas no cabeçalho e, se preciso, setores adicionais.
	difat := u32s(b[76:512])
	prox, qtd := le.Uint32(b[68:]), le.Uint32(b[72:])
	for i := uint32(0); i < qtd && prox != fimCadeia && prox != setorLivre; i++ {
		d, ok := c.setor(prox)
		if !ok || len(d) < c.tamSetor || int(i) > len(b)/c.tamSetor {
			return nil, 0, errCFB
		}
		v := u32s(d)
		difat = append(difat, v[:len(v)-1]...)
		prox = v[len(v)-1]
	}
	setoresFAT := 0
	for _, s := range difat {
		if s == setorLivre || s == fimCadeia {
			continue
		}
		d, ok := c.setor(s)
		// A FAT não pode ter mais setores do que o arquivo inteiro.
		if setoresFAT++; !ok || setoresFAT > len(b)/c.tamSetor {
			return nil, 0, errCFB
		}
		c.fat = append(c.fat, u32s(d)...)
	}
	dir, err := c.cadeia(le.Uint32(b[48:]), -1)
	if err != nil {
		return nil, 0, err
	}
	if s := le.Uint32(b[60:]); s != fimCadeia && s != setorLivre {
		m, err := c.cadeia(s, -1)
		if err != nil {
			return nil, 0, err
		}
		c.miniFAT = u32s(m)
	}
	var fluxos []fluxo
	entradas := 0
	for i := 0; i+128 <= len(dir) && i/128 < maxEntradas; i += 128 {
		e := dir[i : i+128]
		tipo := e[66]
		tamNome := int(le.Uint16(e[64:]))
		if tipo == 0 || tamNome < 2 || tamNome > 64 {
			continue
		}
		entradas++
		u := make([]uint16, tamNome/2-1)
		for j := range u {
			u[j] = le.Uint16(e[2*j:])
		}
		nome := string(utf16.Decode(u))
		ini, tam := le.Uint32(e[116:]), int64(le.Uint64(e[120:]))
		if exp == 9 {
			tam &= 0xFFFFFFFF
		}
		if tam < 0 || tam > maxStream {
			return nil, 0, errCFB
		}
		switch tipo {
		case 5: // raiz: guarda o mini stream
			if tam > 0 {
				if c.miniStream, err = c.cadeia(ini, tam); err != nil {
					return nil, 0, err
				}
			}
		case 2:
			var d []byte
			if tam == 0 {
				d = nil
			} else if uint32(tam) < c.corteMini {
				d, err = c.cadeiaMini(ini, tam)
			} else {
				d, err = c.cadeia(ini, tam)
			}
			if err != nil {
				return nil, 0, err
			}
			fluxos = append(fluxos, fluxo{nome, d})
		}
	}
	return fluxos, entradas, nil
}
