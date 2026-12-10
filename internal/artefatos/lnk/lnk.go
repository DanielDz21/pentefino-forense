// Package lnk lê atalhos do Windows (formato Shell Link, MS-SHLLINK). Um
// atalho em Recent ou numa Jump List prova que o arquivo de destino foi
// aberto e guarda as datas, o tamanho e o volume do destino naquele momento,
// além do nome e do endereço MAC da máquina onde o atalho foi criado.
package lnk

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"
)

// Assinatura é o início de todo atalho: tamanho do cabeçalho e CLSID do Shell Link.
var Assinatura = []byte{0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46}

const (
	temIDList      = 0x00000001
	temLinkInfo    = 0x00000002
	temNome        = 0x00000004
	temRelativo    = 0x00000008
	temPasta       = 0x00000010
	temArgumentos  = 0x00000020
	temIcone       = 0x00000040
	unicode        = 0x00000080
	blocoAmbiente  = 0xA0000001
	blocoRastreio  = 0xA0000003
	tamCabecalho   = 0x4C
	maxBlocosExtra = 64
)

// Atalho é o conteúdo interpretado de um arquivo .lnk.
type Atalho struct {
	// Datas e tamanho do arquivo de destino quando o atalho foi gravado.
	CriacaoAlvo     time.Time `json:"criacao_alvo_utc"`
	AcessoAlvo      time.Time `json:"acesso_alvo_utc"`
	ModificacaoAlvo time.Time `json:"modificacao_alvo_utc"`
	TamanhoAlvo     uint32    `json:"tamanho_alvo"`
	AtributosAlvo   uint32    `json:"atributos_alvo"`

	CaminhoLocal     string `json:"caminho_local,omitempty"`    // ex.: C:\Users\ana\
	SufixoComum      string `json:"sufixo_comum,omitempty"`     // resto do caminho, comum ao local e ao de rede
	Compartilhamento string `json:"compartilhamento,omitempty"` // ex.: \\servidor\pasta
	Dispositivo      string `json:"dispositivo,omitempty"`      // letra mapeada, ex.: Z:
	TipoUnidade      string `json:"tipo_unidade,omitempty"`
	SerieVolume      string `json:"serie_volume,omitempty"`
	RotuloVolume     string `json:"rotulo_volume,omitempty"`

	Descricao        string `json:"descricao,omitempty"`
	CaminhoRelativo  string `json:"caminho_relativo,omitempty"`
	PastaTrabalho    string `json:"pasta_trabalho,omitempty"`
	Argumentos       string `json:"argumentos,omitempty"`
	Icone            string `json:"icone,omitempty"`
	VariavelAmbiente string `json:"destino_com_variavel,omitempty"`

	// Bloco de rastreamento: máquina onde o destino estava.
	Maquina      string    `json:"maquina,omitempty"`
	MAC          string    `json:"mac,omitempty"`
	DroidVolume  string    `json:"droid_volume,omitempty"`
	DroidArquivo string    `json:"droid_arquivo,omitempty"`
	CriacaoDroid time.Time `json:"criacao_droid_utc"`

	Tamanho int `json:"-"` // bytes do atalho, do cabeçalho ao bloco terminal
}

// Destino devolve o melhor caminho conhecido do arquivo de destino.
func (a *Atalho) Destino() string {
	switch {
	case a.CaminhoLocal != "":
		return a.CaminhoLocal + a.SufixoComum
	case a.Compartilhamento != "":
		if a.SufixoComum == "" {
			return a.Compartilhamento
		}
		return strings.TrimRight(a.Compartilhamento, `\`) + `\` + a.SufixoComum
	case a.VariavelAmbiente != "":
		return a.VariavelAmbiente
	case a.CaminhoRelativo != "":
		return a.CaminhoRelativo
	}
	return ""
}

var tiposUnidade = []string{"desconhecida", "sem raiz", "removível", "fixa", "rede", "CD-ROM", "disco em RAM"}

var (
	errAssinatura = errors.New("não é um atalho (assinatura inválida)")
	errCortado    = errors.New("atalho cortado ou corrompido")
)

type leitor struct {
	b []byte
}

func (l leitor) u16(o int) (uint16, bool) {
	if o < 0 || o+2 > len(l.b) {
		return 0, false
	}
	return binary.LittleEndian.Uint16(l.b[o:]), true
}

func (l leitor) u32(o int) (uint32, bool) {
	if o < 0 || o+4 > len(l.b) {
		return 0, false
	}
	return binary.LittleEndian.Uint32(l.b[o:]), true
}

// Ler interpreta um atalho que começa no início de b. Bytes além do fim do
// atalho são ignorados (as Jump Lists personalizadas trazem vários em seguida).
func Ler(b []byte) (*Atalho, error) {
	if len(b) < tamCabecalho || !bytes.Equal(b[:len(Assinatura)], Assinatura) {
		return nil, errAssinatura
	}
	le := binary.LittleEndian
	a := &Atalho{
		AtributosAlvo:   le.Uint32(b[24:]),
		CriacaoAlvo:     filetime(le.Uint64(b[28:])),
		AcessoAlvo:      filetime(le.Uint64(b[36:])),
		ModificacaoAlvo: filetime(le.Uint64(b[44:])),
		TamanhoAlvo:     le.Uint32(b[52:]),
	}
	flags := le.Uint32(b[20:])
	l := leitor{b}
	pos := tamCabecalho
	if flags&temIDList != 0 {
		n, ok := l.u16(pos)
		if !ok || pos+2+int(n) > len(b) {
			return nil, errCortado
		}
		pos += 2 + int(n)
	}
	if flags&temLinkInfo != 0 {
		n, ok := l.u32(pos)
		if !ok || n < 0x1C || pos+int(n) > len(b) {
			return nil, errCortado
		}
		a.linkInfo(b[pos : pos+int(n)])
		pos += int(n)
	}
	for _, c := range []struct {
		bit  uint32
		dest *string
	}{{temNome, &a.Descricao}, {temRelativo, &a.CaminhoRelativo}, {temPasta, &a.PastaTrabalho}, {temArgumentos, &a.Argumentos}, {temIcone, &a.Icone}} {
		if flags&c.bit == 0 {
			continue
		}
		n, ok := l.u16(pos)
		if !ok {
			return nil, errCortado
		}
		pos += 2
		tam := int(n)
		if flags&unicode != 0 {
			tam *= 2
		}
		if pos+tam > len(b) {
			return nil, errCortado
		}
		if flags&unicode != 0 {
			*c.dest = utf16le(b[pos : pos+tam])
		} else {
			*c.dest = ansi(b[pos : pos+tam])
		}
		pos += tam
	}
	for i := 0; i < maxBlocosExtra; i++ {
		n, ok := l.u32(pos)
		if !ok {
			break // sem bloco terminal: aceita o que já foi lido
		}
		if n < 4 {
			pos += 4
			break
		}
		if n < 8 || pos+int(n) > len(b) {
			break
		}
		bloco := b[pos : pos+int(n)]
		switch le.Uint32(bloco[4:]) {
		case blocoRastreio:
			a.rastreio(bloco)
		case blocoAmbiente:
			if len(bloco) >= 8+260+520 {
				a.VariavelAmbiente = cstrUTF16(bloco[8+260 : 8+260+520])
			}
			if a.VariavelAmbiente == "" && len(bloco) >= 8+260 {
				a.VariavelAmbiente = cstr(bloco[8 : 8+260])
			}
		}
		pos += int(n)
	}
	a.Tamanho = pos
	return a, nil
}

// linkInfo interpreta a estrutura LinkInfo (volume, caminho local e de rede).
func (a *Atalho) linkInfo(b []byte) {
	l := leitor{b}
	tamCab, _ := l.u32(4)
	flags, _ := l.u32(8)
	posVol, _ := l.u32(12)
	posLocal, _ := l.u32(16)
	posRede, _ := l.u32(20)
	posSufixo, _ := l.u32(24)
	var posLocalU, posSufixoU uint32
	if tamCab >= 0x24 {
		posLocalU, _ = l.u32(28)
		posSufixoU, _ = l.u32(32)
	}
	sub := func(o uint32) []byte {
		if o == 0 || int(o) >= len(b) {
			return nil
		}
		return b[o:]
	}
	if flags&1 != 0 {
		if v := sub(posVol); len(v) >= 16 {
			lv := leitor{v}
			tam, _ := lv.u32(0)
			if int(tam) <= len(v) && tam >= 16 {
				v = v[:tam]
			}
			tipo, _ := lv.u32(4)
			serie, _ := lv.u32(8)
			posRotulo, _ := lv.u32(12)
			if int(tipo) < len(tiposUnidade) {
				a.TipoUnidade = tiposUnidade[tipo]
			}
			a.SerieVolume = fmt.Sprintf("%08X", serie)
			if posRotulo == 0x14 {
				if pu, ok := lv.u32(16); ok && int(pu) < len(v) {
					a.RotuloVolume = cstrUTF16(v[pu:])
				}
			} else if int(posRotulo) < len(v) {
				a.RotuloVolume = cstr(v[posRotulo:])
			}
		}
		if posLocalU != 0 {
			a.CaminhoLocal = cstrUTF16(sub(posLocalU))
		}
		if a.CaminhoLocal == "" {
			a.CaminhoLocal = cstr(sub(posLocal))
		}
	}
	if flags&2 != 0 {
		if r := sub(posRede); len(r) >= 0x14 {
			lr := leitor{r}
			tam, _ := lr.u32(0)
			if int(tam) <= len(r) && tam >= 0x14 {
				r = r[:tam]
			}
			rflags, _ := lr.u32(4)
			posNome, _ := lr.u32(8)
			posDisp, _ := lr.u32(12)
			nomeU, dispU := uint32(0), uint32(0)
			if posNome > 0x14 {
				nomeU, _ = lr.u32(20)
				dispU, _ = lr.u32(24)
			}
			rsub := func(o uint32) []byte {
				if o == 0 || int(o) >= len(r) {
					return nil
				}
				return r[o:]
			}
			if nomeU != 0 {
				a.Compartilhamento = cstrUTF16(rsub(nomeU))
			}
			if a.Compartilhamento == "" {
				a.Compartilhamento = cstr(rsub(posNome))
			}
			if rflags&1 != 0 {
				if dispU != 0 {
					a.Dispositivo = cstrUTF16(rsub(dispU))
				}
				if a.Dispositivo == "" {
					a.Dispositivo = cstr(rsub(posDisp))
				}
			}
		}
	}
	if posSufixoU != 0 {
		a.SufixoComum = cstrUTF16(sub(posSufixoU))
	}
	if a.SufixoComum == "" {
		a.SufixoComum = cstr(sub(posSufixo))
	}
}

// rastreio interpreta o TrackerDataBlock: nome NetBIOS da máquina e os
// identificadores (droids) do volume e do arquivo. O droid do arquivo é um
// UUID versão 1, que carrega o MAC e o horário em que foi gerado.
func (a *Atalho) rastreio(b []byte) {
	if len(b) < 0x60 {
		return
	}
	a.Maquina = cstr(b[16:32])
	a.DroidVolume = GUID(b[32:48])
	a.DroidArquivo = GUID(b[48:64])
	a.MAC, a.CriacaoDroid = MACeHorario(b[48:64])
}

// GUID formata 16 bytes no formato usado pelo Windows.
func GUID(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	le := binary.LittleEndian
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x", le.Uint32(b), le.Uint16(b[4:]), le.Uint16(b[6:]),
		b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

// MACeHorario extrai o endereço MAC e o horário de um UUID versão 1. Para
// outras versões devolve vazio.
func MACeHorario(b []byte) (string, time.Time) {
	if len(b) < 16 {
		return "", time.Time{}
	}
	le := binary.LittleEndian
	alto := le.Uint16(b[6:])
	if alto>>12 != 1 {
		return "", time.Time{}
	}
	mac := fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[10], b[11], b[12], b[13], b[14], b[15])
	// Intervalos de 100 ns desde 15/10/1582.
	ts := uint64(alto&0x0FFF)<<48 | uint64(le.Uint16(b[4:]))<<32 | uint64(le.Uint32(b))
	const de1582a1970 = 122192928000000000
	if ts < de1582a1970 {
		return mac, time.Time{}
	}
	ts -= de1582a1970
	return mac, time.Unix(int64(ts/10000000), int64(ts%10000000)*100).UTC()
}

// Procurar devolve as posições em que há uma assinatura de atalho.
func Procurar(b []byte) []int {
	var pos []int
	for i := 0; ; {
		j := bytes.Index(b[i:], Assinatura)
		if j < 0 {
			return pos
		}
		pos = append(pos, i+j)
		i += j + len(Assinatura)
	}
}

func filetime(v uint64) time.Time {
	const epoca = 116444736000000000
	if v < epoca || v > 1<<62 {
		return time.Time{}
	}
	v -= epoca
	return time.Unix(int64(v/10000000), int64(v%10000000)*100).UTC()
}

// ansi converte texto na página de código do Windows ocidental (1252). A
// página real depende do idioma da máquina de origem; para os demais idiomas
// o atalho traz também a versão Unicode, que tem preferência.
func ansi(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return ansi(b)
}

func utf16le(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func cstrUTF16(b []byte) string {
	for i := 0; i+1 < len(b); i += 2 {
		if b[i] == 0 && b[i+1] == 0 {
			return utf16le(b[:i])
		}
	}
	return utf16le(b)
}
