package memoria

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Leitor de BTF (BPF Type Format), o que o kernel publica em
// /sys/kernel/btf/vmlinux: os tipos de todas as estruturas, com o
// deslocamento de cada campo naquela compilação.

const (
	btfInt, btfPtr, btfArray, btfStruct, btfUnion, btfEnum, btfFwd, btfTypedef    = 1, 2, 3, 4, 5, 6, 7, 8
	btfVolatile, btfConst, btfRestrict, btfFunc, btfFuncProto, btfVar, btfDatasec = 9, 10, 11, 12, 13, 14, 15
	btfFloat, btfDeclTag, btfTypeTag, btfEnum64                                   = 16, 17, 18, 19

	maxTiposBTF    = 4 << 20
	maxResolucao   = 64 // typedef de typedef de const...
	maxAninhamento = 16
)

type tipoBTF struct {
	nome    uint32
	especie uint8
	kflag   bool
	vlen    uint16
	tamanho uint32 // tamanho (struct, union, int) ou tipo apontado (ptr, typedef...)
	extra   uint32 // posição, nos dados, do que vem depois do cabeçalho do tipo
}

// Tipos é o conjunto de tipos de um kernel.
type Tipos struct {
	tipos   []tipoBTF // o índice é o identificador; 0 é void
	dados   []byte    // seção de tipos
	textos  []byte
	porNome map[string]uint32 // struct e union com nome
}

// Campo é um campo de estrutura já localizado.
type Campo struct {
	Deslocamento uint64 // em bytes, a partir do começo da estrutura pedida
	Tamanho      uint64 // em bytes; 0 se não for possível calcular
	Elementos    uint32 // de vetor; 0 se não for vetor
	Estrutura    string // nome da struct ou union do campo, se for uma (ou ponteiro para uma)
	Ponteiro     bool
}

// LerBTF interpreta o conteúdo de /sys/kernel/btf/vmlinux.
func LerBTF(b []byte) (*Tipos, error) {
	if len(b) < 24 || binary.LittleEndian.Uint16(b) != 0xEB9F {
		return nil, errors.New("o arquivo não é BTF (little-endian)")
	}
	cab := binary.LittleEndian.Uint32(b[4:])
	le := func(o int) uint32 { return binary.LittleEndian.Uint32(b[o:]) }
	tOff, tLen, sOff, sLen := uint64(le(8)), uint64(le(12)), uint64(le(16)), uint64(le(20))
	base := uint64(cab)
	if base < 24 || base > uint64(len(b)) || base+tOff+tLen > uint64(len(b)) || base+sOff+sLen > uint64(len(b)) {
		return nil, errors.New("cabeçalho BTF inválido")
	}
	t := &Tipos{dados: b[base+tOff : base+tOff+tLen], textos: b[base+sOff : base+sOff+sLen], porNome: map[string]uint32{}}
	t.tipos = append(t.tipos, tipoBTF{}) // void
	d := t.dados
	for pos := uint64(0); pos+12 <= uint64(len(d)); {
		if len(t.tipos) >= maxTiposBTF {
			return nil, errors.New("BTF com tipos demais")
		}
		info := binary.LittleEndian.Uint32(d[pos+4:])
		tp := tipoBTF{nome: binary.LittleEndian.Uint32(d[pos:]), especie: uint8(info >> 24 & 0x1f), kflag: info>>31 == 1, vlen: uint16(info),
			tamanho: binary.LittleEndian.Uint32(d[pos+8:]), extra: uint32(pos + 12)}
		pos += 12
		var mais uint64
		switch tp.especie {
		case btfInt, btfVar, btfDeclTag:
			mais = 4
		case btfArray:
			mais = 12
		case btfStruct, btfUnion, btfDatasec, btfEnum64:
			mais = 12 * uint64(tp.vlen)
		case btfEnum, btfFuncProto:
			mais = 8 * uint64(tp.vlen)
		case btfPtr, btfFwd, btfTypedef, btfVolatile, btfConst, btfRestrict, btfFunc, btfFloat, btfTypeTag:
		default:
			return nil, fmt.Errorf("BTF com espécie de tipo desconhecida (%d)", tp.especie)
		}
		if pos+mais > uint64(len(d)) {
			return nil, errors.New("BTF cortado")
		}
		pos += mais
		if tp.especie == btfStruct || tp.especie == btfUnion {
			// Há estruturas homônimas (uma por arquivo que a declara de novo):
			// fica a maior, que é a definição completa.
			if n := t.texto(tp.nome); n != "" {
				if ant, ok := t.porNome[n]; !ok || t.tipos[ant].tamanho < tp.tamanho {
					t.porNome[n] = uint32(len(t.tipos))
				}
			}
		}
		t.tipos = append(t.tipos, tp)
	}
	if len(t.tipos) < 2 {
		return nil, errors.New("BTF sem tipos")
	}
	return t, nil
}

func (t *Tipos) texto(off uint32) string {
	if uint64(off) >= uint64(len(t.textos)) {
		return ""
	}
	s := t.textos[off:]
	for i, c := range s {
		if c == 0 {
			return string(s[:i])
		}
		if i >= 256 {
			break
		}
	}
	return ""
}

// resolver tira typedef, const, volatile e afins.
func (t *Tipos) resolver(id uint32) (uint32, *tipoBTF) {
	for i := 0; i < maxResolucao; i++ {
		if id == 0 || int(id) >= len(t.tipos) {
			return 0, nil
		}
		tp := &t.tipos[id]
		switch tp.especie {
		case btfTypedef, btfVolatile, btfConst, btfRestrict, btfTypeTag:
			id = tp.tamanho
		default:
			return id, tp
		}
	}
	return 0, nil
}

// tamanhoDe devolve o tamanho em bytes de um tipo (0 se desconhecido).
func (t *Tipos) tamanhoDe(id uint32, nivel int) uint64 {
	_, tp := t.resolver(id)
	if tp == nil || nivel > maxAninhamento {
		return 0
	}
	switch tp.especie {
	case btfInt, btfStruct, btfUnion, btfEnum, btfEnum64, btfFloat:
		return uint64(tp.tamanho)
	case btfPtr:
		return 8
	case btfArray:
		if uint64(tp.extra)+12 > uint64(len(t.dados)) {
			return 0
		}
		return t.tamanhoDe(binary.LittleEndian.Uint32(t.dados[tp.extra:]), nivel+1) * uint64(binary.LittleEndian.Uint32(t.dados[tp.extra+8:]))
	}
	return 0
}

// Tamanho devolve o tamanho de uma struct ou union.
func (t *Tipos) Tamanho(estrutura string) (uint64, bool) {
	id, ok := t.porNome[estrutura]
	if !ok {
		return 0, false
	}
	return uint64(t.tipos[id].tamanho), true
}

// Tem diz se a estrutura existe e tem o campo.
func (t *Tipos) Tem(estrutura, campo string) bool {
	_, err := t.Campo(estrutura, campo)
	return err == nil
}

// Campo localiza um campo. O caminho pode descer por estruturas aninhadas
// ("f_path.dentry") e atravessa structs e unions anônimas sozinho.
func (t *Tipos) Campo(estrutura, caminho string) (Campo, error) {
	id, ok := t.porNome[estrutura]
	if !ok {
		return Campo{}, fmt.Errorf("o kernel desta imagem não tem a estrutura %s", estrutura)
	}
	var c Campo
	partes := strings.Split(caminho, ".")
	for i, p := range partes {
		desl, tipo, ok := t.membro(id, p, 0)
		if !ok {
			return Campo{}, fmt.Errorf("o kernel desta imagem não tem o campo %s.%s", estrutura, caminho)
		}
		c.Deslocamento += desl
		rid, rtp := t.resolver(tipo)
		if i < len(partes)-1 {
			if rtp == nil || (rtp.especie != btfStruct && rtp.especie != btfUnion) {
				return Campo{}, fmt.Errorf("%s.%s: %s não é uma estrutura", estrutura, caminho, p)
			}
			id = rid
			continue
		}
		c.Tamanho = t.tamanhoDe(tipo, 0)
		if rtp == nil {
			break
		}
		if rtp.especie == btfArray && uint64(rtp.extra)+12 <= uint64(len(t.dados)) {
			c.Elementos = binary.LittleEndian.Uint32(t.dados[rtp.extra+8:])
			_, rtp = t.resolver(binary.LittleEndian.Uint32(t.dados[rtp.extra:]))
		}
		if rtp != nil && rtp.especie == btfPtr {
			c.Ponteiro = true
			_, rtp = t.resolver(rtp.tamanho)
		}
		if rtp != nil && (rtp.especie == btfStruct || rtp.especie == btfUnion) {
			c.Estrutura = t.texto(rtp.nome)
		}
	}
	return c, nil
}

// membro procura um campo pelo nome, entrando nas structs e unions anônimas.
func (t *Tipos) membro(id uint32, nome string, nivel int) (desl uint64, tipo uint32, ok bool) {
	if nivel > maxAninhamento || int(id) >= len(t.tipos) {
		return 0, 0, false
	}
	tp := &t.tipos[id]
	if tp.especie != btfStruct && tp.especie != btfUnion {
		return 0, 0, false
	}
	for i := 0; i < int(tp.vlen); i++ {
		o := uint64(tp.extra) + 12*uint64(i)
		if o+12 > uint64(len(t.dados)) {
			return 0, 0, false
		}
		mNome, mTipo, mDesl := binary.LittleEndian.Uint32(t.dados[o:]), binary.LittleEndian.Uint32(t.dados[o+4:]), binary.LittleEndian.Uint32(t.dados[o+8:])
		if tp.kflag {
			mDesl &= 0xffffff // os 8 bits de cima são o tamanho do campo de bits
		}
		if n := t.texto(mNome); n == nome {
			return uint64(mDesl / 8), mTipo, true
		} else if n == "" {
			if rid, rtp := t.resolver(mTipo); rtp != nil && (rtp.especie == btfStruct || rtp.especie == btfUnion) {
				if d, tt, ok := t.membro(rid, nome, nivel+1); ok {
					return uint64(mDesl/8) + d, tt, true
				}
			}
		}
	}
	return 0, 0, false
}
