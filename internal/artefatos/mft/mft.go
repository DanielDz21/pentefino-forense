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
	"time"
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

	// Datas do atributo $STANDARD_INFORMATION (as que o Explorer mostra) e
	// tamanho do conteúdo ($DATA sem nome). Zeradas quando o registro não as tem.
	Criacao     time.Time
	Modificacao time.Time
	MudancaMFT  time.Time
	Acesso      time.Time
	Tamanho     uint64
	TemDados    bool // o registro traz o início do conteúdo ($DATA); senão ele está noutro registro
	NomeDOS     bool // só o nome curto (8.3) está neste registro; o longo está numa extensão
	Principal   bool // o tamanho veio do fluxo principal (sem nome), não de um fluxo com nome

	// Datas do atributo $FILE_NAME do nome escolhido. O Windows só as grava ao
	// criar, renomear ou mover o arquivo, e os programas comuns não conseguem
	// alterá-las; por isso servem de contraprova às datas do
	// $STANDARD_INFORMATION, que qualquer programa pode trocar.
	CriacaoNome     time.Time
	ModificacaoNome time.Time
}

const (
	atrPadrao = 0x10
	atrDados  = 0x80
)

// filetime converte o horário do NTFS (intervalos de 100 ns desde 1601) em UTC.
func filetime(v uint64) time.Time {
	const epoca = 116444736000000000
	if v < epoca || v > 1<<62 {
		return time.Time{}
	}
	v -= epoca
	return time.Unix(int64(v/10000000), int64(v%10000000)*100).UTC()
}

// datas preenche as datas e o tamanho a partir dos atributos do registro.
func datas(reg []byte, x *Registro) {
	le := binary.LittleEndian
	off := int(le.Uint16(reg[0x14:]))
	for off+16 <= len(reg) {
		tipo := le.Uint32(reg[off:])
		if tipo == atrFim {
			return
		}
		tam := int(le.Uint32(reg[off+4:]))
		if tam < 16 || off+tam > len(reg) {
			return
		}
		a := reg[off : off+tam]
		off += tam
		residente := a[8] == 0
		switch {
		case tipo == atrPadrao && residente && tam >= 0x18:
			vt, vo := int(le.Uint32(a[0x10:])), int(le.Uint16(a[0x14:]))
			if vt >= 32 && vo+vt <= tam {
				v := a[vo:]
				x.Criacao, x.Modificacao, x.MudancaMFT, x.Acesso = filetime(le.Uint64(v)), filetime(le.Uint64(v[8:])), filetime(le.Uint64(v[16:])), filetime(le.Uint64(v[24:]))
			}
		case tipo == atrDados && (a[9] == 0 || !x.TemDados):
			// O fluxo principal (sem nome) vale mais que um fluxo com nome; este só
			// serve a arquivos de sistema que não têm o principal (como o $Secure).
			if x.Principal {
				continue
			}
			if residente && tam >= 0x18 {
				x.Tamanho, x.TemDados, x.Principal = uint64(le.Uint32(a[0x10:])), true, a[9] == 0
			} else if !residente && tam >= 0x38 && le.Uint64(a[0x10:]) == 0 {
				x.Tamanho, x.TemDados, x.Principal = le.Uint64(a[0x30:]), true, a[9] == 0
			}
		}
	}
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
func Percorrer(r io.Reader, fn func(Registro) error) error { return percorrer(r, false, fn) }

// PercorrerTudo é como Percorrer, mas entrega também os registros sem nome
// (Nome vazio): registros base cujo nome está numa extensão e extensões que
// só trazem o conteúdo. Serve a quem precisa juntar as partes de um arquivo
// espalhado por vários registros ($ATTRIBUTE_LIST).
func PercorrerTudo(r io.Reader, fn func(Registro) error) error { return percorrer(r, true, fn) }

func percorrer(r io.Reader, tudo bool, fn func(Registro) error) error {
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
		temNome := nome(reg, &x)
		if !temNome && !tudo {
			continue
		}
		datas(reg, &x)
		if !temNome && x.Extensao && !x.TemDados {
			continue // extensão sem nome nem conteúdo: nada a aproveitar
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
		x.Pai, x.SeqPai, x.Nome, x.NomeDOS = pai&0xFFFFFFFFFFFF, uint16(pai>>48), string(utf16.Decode(u)), v[65] == nomeDOS
		x.CriacaoNome, x.ModificacaoNome = filetime(le.Uint64(v[8:])), filetime(le.Uint64(v[16:]))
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
	nos    map[uint64]no
	longos map[uint64]bool // entradas cujo nome longo já foi visto
	// apagados guarda as pastas apagadas cujo registro ainda não foi reaproveitado,
	// pela referência que os filhos ainda apontam: o NTFS soma 1 à sequência do
	// registro ao liberá-lo, então a pasta apagada de sequência N+1 é a que os
	// filhos conhecem como N.
	apagados map[uint64]no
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
		a.Registrar(x)
		return nil
	})
}

// Registrar acrescenta o registro à árvore, se ele for (ou puder ser) um
// diretório em uso, ou um diretório apagado cujo registro ainda existe (para
// dar caminho aos arquivos apagados junto com a pasta). O nome longo, que pode estar num registro de extensão,
// prevalece sobre o nome curto do registro base, venha em que ordem vier.
func (a *Arvore) Registrar(x Registro) {
	if x.Nome != "" && !x.EmUso && x.Diretorio && !x.Extensao && x.Sequencia > 0 {
		k := chave(x.Entrada, x.Sequencia-1)
		if _, tem := a.apagados[k]; !tem || !x.NomeDOS {
			if a.apagados == nil {
				a.apagados = map[uint64]no{}
			}
			a.apagados[k] = no{x.Pai, x.SeqPai, x.Nome}
		}
		return
	}
	if x.Nome == "" || !x.EmUso || !(x.Diretorio || x.Extensao) {
		return
	}
	if x.NomeDOS && a.Tem(x.Entrada, x.Sequencia) {
		return
	}
	if !x.NomeDOS {
		if a.longos == nil {
			a.longos = map[uint64]bool{}
		}
		a.longos[chave(x.Entrada, x.Sequencia)] = true
	} else if a.longos[chave(x.Entrada, x.Sequencia)] {
		return
	}
	a.Definir(x.Entrada, x.Sequencia, x.Pai, x.SeqPai, x.Nome)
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
			// pasta apagada, com o registro ainda intacto
			if n, ok = a.apagados[chave(entrada, seq)]; !ok {
				break
			}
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
