package prefetch

import (
	"encoding/binary"
	"errors"
)

// DescomprimirXpressHuffman implementa o algoritmo LZXPRESS Huffman descrito
// em [MS-XCA] seção 2.2.4, usado nos arquivos Prefetch do Windows 10/11
// (assinatura MAM). tamanho é o tamanho descomprimido esperado.
func DescomprimirXpressHuffman(in []byte, tamanho int) ([]byte, error) {
	if tamanho < 0 || tamanho > 64<<20 {
		return nil, errors.New("tamanho descomprimido inválido")
	}
	out := make([]byte, 0, tamanho)
	pos := 0
	var tabela [1 << 15]uint16
	var compr [512]uint8
	for len(out) < tamanho {
		if pos+256+4 > len(in) {
			return nil, errors.New("dados comprimidos truncados")
		}
		for i := 0; i < 256; i++ {
			compr[2*i] = in[pos+i] & 0x0F
			compr[2*i+1] = in[pos+i] >> 4
		}
		// tabela canônica: códigos por (comprimento, símbolo)
		n := 0
		for bits := uint8(1); bits <= 15; bits++ {
			for s := 0; s < 512; s++ {
				if compr[s] != bits {
					continue
				}
				q := 1 << (15 - bits)
				if n+q > len(tabela) {
					return nil, errors.New("tabela de Huffman inválida")
				}
				for k := 0; k < q; k++ {
					tabela[n+k] = uint16(s)
				}
				n += q
			}
		}
		if n != len(tabela) {
			return nil, errors.New("tabela de Huffman incompleta")
		}
		pos += 256
		le16 := func() uint32 {
			if pos+2 > len(in) {
				pos += 2
				return 0 // além do fim: zeros, como a especificação permite no último bloco
			}
			v := uint32(binary.LittleEndian.Uint16(in[pos:]))
			pos += 2
			return v
		}
		prox := le16()<<16 | le16()
		extra := 16
		consumir := func(n int) {
			prox <<= uint(n)
			extra -= n
			if extra < 0 {
				prox |= le16() << uint(-extra)
				extra += 16
			}
		}
		fimBloco := len(out) + 65536
		if fimBloco > tamanho {
			fimBloco = tamanho
		}
		for len(out) < fimBloco {
			sim := tabela[prox>>17]
			consumir(int(compr[sim]))
			if sim < 256 {
				out = append(out, byte(sim))
				continue
			}
			if sim == 256 && pos >= len(in) && len(out) >= tamanho {
				break
			}
			sim -= 256
			comp := int(sim & 15)
			bitsDesl := int(sim >> 4)
			if comp == 15 {
				if pos >= len(in) {
					return nil, errors.New("comprimento estendido além do fim")
				}
				comp = int(in[pos])
				pos++
				if comp == 255 {
					if pos+2 > len(in) {
						return nil, errors.New("comprimento estendido além do fim")
					}
					comp = int(binary.LittleEndian.Uint16(in[pos:]))
					pos += 2
					if comp == 0 {
						if pos+4 > len(in) {
							return nil, errors.New("comprimento estendido além do fim")
						}
						comp = int(binary.LittleEndian.Uint32(in[pos:]))
						pos += 4
					}
					if comp < 15 {
						return nil, errors.New("comprimento de cópia inválido")
					}
					comp -= 15
				}
				comp += 15
			}
			comp += 3
			desl := 1 << bitsDesl
			if bitsDesl > 0 {
				desl += int(prox >> (32 - uint(bitsDesl)))
				consumir(bitsDesl)
			}
			if desl > len(out) || comp > tamanho-len(out) {
				return nil, errors.New("referência fora dos dados")
			}
			ini := len(out) - desl
			for k := 0; k < comp; k++ { // pode sobrepor: copiar byte a byte
				out = append(out, out[ini+k])
			}
		}
	}
	return out, nil
}
