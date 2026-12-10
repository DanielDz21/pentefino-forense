// Package mft percorre uma cópia da $MFT do NTFS para descobrir o nome e o
// diretório de cada registro. Serve para transformar as referências do diário
// USN (número do registro + sequência) em caminhos completos.
package mft

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"unicode/utf16"
)

// Registro é o resumo de um registro FILE da $MFT.
type Registro struct {
	Entrada   uint64
	Sequencia uint16
	Pai       uint64
	SeqPai    uint16
	Nome      string
	Diretorio bool
	EmUso     bool
	Extensao  bool // nome achado num registro de extensão ($ATTRIBUTE_LIST); Diretorio não é confiável
}

const (
	atrNome   = 0x30
	atrFim    = 0xFFFFFFFF
	raiz      = 5
	nomeDOS   = 2
	maxNiveis = 128
)

// Percorrer lê a $MFT em sequência e chama fn para cada registro base que
// tenha nome. Registros de extensão, vazios ou corrompidos são pulados.
func Percorrer(r io.Reader, fn func(Registro) error) error {
	br := bufio.NewReaderSize(r, 1<<20)
	cab, err := br.Peek(0x20)
	if err != nil {
		return errors.New("$MFT curta demais")
	}
	if string(cab[:4]) != "FILE" {
		return errors.New("não é uma $MFT (assinatura FILE ausente)")
	}
	tam := int(binary.LittleEndian.Uint32(cab[0x1C:]))
	if tam != 1024 && tam != 4096 {
		return errors.New("tamanho de registro da $MFT não suportado")
	}
	reg := make([]byte, tam)
	for n := uint64(0); ; n++ {
		if _, err := io.ReadFull(br, reg); err != nil {
			return nil // fim, ou último registro cortado
		}
		if string(reg[:4]) != "FILE" || !fixups(reg) {
			continue
		}
		flags := binary.LittleEndian.Uint16(reg[0x16:])
		x := Registro{Entrada: n, Sequencia: binary.LittleEndian.Uint16(reg[0x10:]), EmUso: flags&1 != 0, Diretorio: flags&2 != 0}
		if base := binary.LittleEndian.Uint64(reg[0x20:]); base&0xFFFFFFFFFFFF != 0 {
			// Registro de extensão: em arquivos com $ATTRIBUTE_LIST o nome pode estar aqui.
			x.Entrada, x.Sequencia, x.Extensao, x.Diretorio = base&0xFFFFFFFFFFFF, uint16(base>>48), true, false
		}
		if !nome(reg, &x) {
			continue
		}
		if err := fn(x); err != nil {
			return err
		}
	}
}

// fixups restaura os dois últimos bytes de cada setor (update sequence array).
func fixups(reg []byte) bool {
	off, qtd := int(binary.LittleEndian.Uint16(reg[4:])), int(binary.LittleEndian.Uint16(reg[6:]))
	if qtd == 0 || off+2*qtd > len(reg) {
		return false
	}
	for i := 1; i < qtd; i++ {
		fim := i*512 - 2
		if fim+2 > len(reg) {
			break
		}
		if reg[fim] != reg[off] || reg[fim+1] != reg[off+1] {
			return false
		}
		copy(reg[fim:fim+2], reg[off+2*i:off+2*i+2])
	}
	return true
}

// nome preenche pai e nome a partir do atributo $FILE_NAME, preferindo o nome
// longo ao nome curto do DOS.
func nome(reg []byte, x *Registro) bool {
	le := binary.LittleEndian
	achou := false
	off := int(le.Uint16(reg[0x14:]))
	for off+16 <= len(reg) {
		tipo := le.Uint32(reg[off:])
		if tipo == atrFim {
			break
		}
		tam := int(le.Uint32(reg[off+4:]))
		if tam < 16 || off+tam > len(reg) {
			break
		}
		a := reg[off : off+tam]
		off += tam
		if tipo != atrNome || a[8] != 0 || tam < 0x18 {
			continue
		}
		vt, vo := int(le.Uint32(a[0x10:])), int(le.Uint16(a[0x14:]))
		if vo+vt > tam || vt < 66 {
			continue
		}
		v := a[vo : vo+vt]
		n := int(v[64])
		if 66+2*n > len(v) {
			continue
		}
		if achou && v[65] == nomeDOS {
			continue
		}
		pai := le.Uint64(v)
		u := make([]uint16, n)
		for i := range u {
			u[i] = le.Uint16(v[66+2*i:])
		}
		x.Pai, x.SeqPai, x.Nome = pai&0xFFFFFFFFFFFF, uint16(pai>>48), string(utf16.Decode(u))
		achou = true
		if v[65] != nomeDOS {
			break
		}
	}
	return achou
}

type no struct {
	pai    uint64
	seqPai uint16
	nome   string
}

// Arvore guarda os diretórios conhecidos, por número de registro e sequência.
// A sequência distingue um diretório apagado de outro que reutilizou o mesmo
// registro da $MFT.
type Arvore struct {
	nos map[uint64]no
}

func chave(entrada uint64, seq uint16) uint64 { return entrada&0xFFFFFFFFFFFF | uint64(seq)<<48 }

// NovaArvore cria uma árvore vazia.
func NovaArvore() *Arvore { return &Arvore{nos: map[uint64]no{}} }

// Definir registra (ou atualiza) um diretório.
func (a *Arvore) Definir(entrada uint64, seq uint16, pai uint64, seqPai uint16, nome string) {
	a.nos[chave(entrada, seq)] = no{pai, seqPai, nome}
}

// Tem informa se o diretório é conhecido.
func (a *Arvore) Tem(entrada uint64, seq uint16) bool {
	_, ok := a.nos[chave(entrada, seq)]
	return ok
}

// Diretorios devolve quantos diretórios a árvore conhece.
func (a *Arvore) Diretorios() int { return len(a.nos) }

// CarregarDiretorios acrescenta à árvore os diretórios de uma $MFT.
func (a *Arvore) CarregarDiretorios(r io.Reader) error {
	return Percorrer(r, func(x Registro) error {
		if (x.Diretorio || x.Extensao) && x.EmUso {
			a.Definir(x.Entrada, x.Sequencia, x.Pai, x.SeqPai, x.Nome)
		}
		return nil
	})
}

// Caminho devolve o caminho do diretório (ex.: `\Users\ana\Downloads`). Se
// algum nível não for conhecido, o caminho começa com `?\` e completo é falso.
func (a *Arvore) Caminho(entrada uint64, seq uint16) (caminho string, completo bool) {
	var partes []string
	for i := 0; i < maxNiveis; i++ {
		if entrada == raiz {
			return juntar(partes, true), true
		}
		n, ok := a.nos[chave(entrada, seq)]
		if !ok {
			break
		}
		partes = append(partes, n.nome)
		entrada, seq = n.pai, n.seqPai
	}
	return juntar(partes, false), false
}

func juntar(partes []string, completo bool) string {
	var b strings.Builder
	if !completo {
		b.WriteString("?")
	}
	for i := len(partes) - 1; i >= 0; i-- {
		b.WriteString(`\`)
		b.WriteString(partes[i])
	}
	return b.String()
}
