// Package memoria lê imagens de memória RAM de Linux no formato LiME (o do
// AVML) e tira delas a lista de processos e as regiões de memória de cada um,
// direto das estruturas do kernel.
//
// Em vez de um pacote de símbolos por versão de kernel, usa o que a própria
// máquina entrega na hora da coleta: os tipos em /sys/kernel/btf/vmlinux
// (BTF) e os endereços em /proc/kallsyms.
//
// Experimental: só x86-64, só leitura, com limites em todos os percursos.
package memoria

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
)

const (
	magicaLiME    = 0x4C694D45
	cabecalhoLiME = 32
	maxFaixas     = 1 << 16 // uma imagem de verdade tem poucas; os recortes de teste, milhares
	// TamPagina é o tamanho da página do x86-64.
	TamPagina = 4096
)

// Faixa é um trecho contíguo da memória física presente na imagem.
type Faixa struct {
	Inicio  uint64 // endereço físico do primeiro byte
	Tamanho uint64
	posicao int64 // onde os dados começam no arquivo
}

// Imagem é uma imagem de memória física aberta.
type Imagem struct {
	r      io.ReaderAt
	Faixas []Faixa
}

// ErrAusente indica endereço físico que a imagem não contém.
var ErrAusente = errors.New("endereço físico fora da imagem")

// AbrirLiME lê os cabeçalhos de uma imagem LiME.
func AbrirLiME(r io.ReaderAt, tam int64) (*Imagem, error) {
	img := &Imagem{r: r}
	var cab [cabecalhoLiME]byte
	for pos := int64(0); pos < tam; {
		if len(img.Faixas) >= maxFaixas {
			return nil, errors.New("imagem LiME com faixas demais")
		}
		if _, err := r.ReadAt(cab[:], pos); err != nil {
			if len(img.Faixas) > 0 {
				break // imagem cortada no fim: fica o que foi lido
			}
			return nil, fmt.Errorf("cabeçalho LiME: %w", err)
		}
		if binary.LittleEndian.Uint32(cab[0:]) != magicaLiME {
			if len(img.Faixas) > 0 {
				break
			}
			return nil, errors.New("o arquivo não é uma imagem LiME")
		}
		if v := binary.LittleEndian.Uint32(cab[4:]); v != 1 {
			return nil, fmt.Errorf("versão %d do LiME não suportada (imagem compactada do AVML precisa ser expandida antes)", v)
		}
		ini, fim := binary.LittleEndian.Uint64(cab[8:]), binary.LittleEndian.Uint64(cab[16:])
		if fim < ini || fim-ini >= 1<<46 {
			return nil, errors.New("faixa LiME inválida")
		}
		n := fim - ini + 1
		pos += cabecalhoLiME
		if int64(n) > tam-pos {
			n = uint64(tam - pos) // cortada
		}
		if n > 0 {
			img.Faixas = append(img.Faixas, Faixa{Inicio: ini, Tamanho: n, posicao: pos})
		}
		pos += int64(n)
	}
	if len(img.Faixas) == 0 {
		return nil, errors.New("imagem LiME sem dados")
	}
	sort.Slice(img.Faixas, func(i, j int) bool { return img.Faixas[i].Inicio < img.Faixas[j].Inicio })
	return img, nil
}

// AbrirBruta trata o arquivo como memória física contígua a partir do
// endereço 0 (cópia feita por um hipervisor, por exemplo).
func AbrirBruta(r io.ReaderAt, tam int64) (*Imagem, error) {
	if tam <= 0 {
		return nil, errors.New("imagem vazia")
	}
	return &Imagem{r: r, Faixas: []Faixa{{Inicio: 0, Tamanho: uint64(tam)}}}, nil
}

// Total devolve quantos bytes de memória física a imagem tem.
func (i *Imagem) Total() uint64 {
	var t uint64
	for _, f := range i.Faixas {
		t += f.Tamanho
	}
	return t
}

func (i *Imagem) faixaDe(end uint64) *Faixa {
	n := sort.Search(len(i.Faixas), func(k int) bool { return i.Faixas[k].Inicio+i.Faixas[k].Tamanho > end })
	if n < len(i.Faixas) && i.Faixas[n].Inicio <= end {
		return &i.Faixas[n]
	}
	return nil
}

// LerFisico lê len(b) bytes a partir de um endereço físico. A leitura pode
// atravessar faixas vizinhas; se algum byte não estiver na imagem, devolve
// ErrAusente.
func (i *Imagem) LerFisico(end uint64, b []byte) error {
	for len(b) > 0 {
		f := i.faixaDe(end)
		if f == nil {
			return ErrAusente
		}
		n := uint64(len(b))
		if resto := f.Inicio + f.Tamanho - end; n > resto {
			n = resto
		}
		if _, err := i.r.ReadAt(b[:n], f.posicao+int64(end-f.Inicio)); err != nil {
			return fmt.Errorf("leitura da imagem: %w", err)
		}
		b, end = b[n:], end+n
	}
	return nil
}
