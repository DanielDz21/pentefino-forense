// Package prefetch interpreta arquivos Prefetch (.pf) do Windows XP ao
// Windows 11, inclusive os comprimidos (MAM, LZXPRESS Huffman) do Windows
// 10/11, sem depender de APIs do Windows.
package prefetch

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"
)

// Volume descreve um volume referenciado pelo Prefetch.
type Volume struct {
	Dispositivo string    `json:"dispositivo"`
	Serial      string    `json:"serial"`
	Criacao     time.Time `json:"criacao_utc"`
	Diretorios  []string  `json:"diretorios,omitempty"`
}

// Prefetch é o conteúdo interpretado de um arquivo .pf.
type Prefetch struct {
	Versao      int         `json:"versao"`
	Executavel  string      `json:"executavel"`
	Hash        string      `json:"hash"`
	Tamanho     uint32      `json:"tamanho"`
	Comprimido  bool        `json:"comprimido"`
	Execucoes   int         `json:"execucoes"`
	UltimasExec []time.Time `json:"ultimas_execucoes_utc"`
	Volumes     []Volume    `json:"volumes"`
	Arquivos    []string    `json:"arquivos_referenciados"`
}

type layout struct {
	infoTam, ultOff, ultQtd, execOff, volTam int
	execPodeMover                            bool
}

var layouts = map[int]layout{
	17: {68, 36, 1, 60, 40, false},
	23: {156, 44, 1, 68, 104, false},
	26: {224, 44, 8, 124, 104, false},
	30: {224, 44, 8, 124, 96, true},
	31: {224, 44, 8, 124, 96, true},
}

// Ler interpreta o conteúdo bruto de um arquivo .pf.
func Ler(b []byte) (pf *Prefetch, err error) {
	defer func() {
		if r := recover(); r != nil {
			pf, err = nil, fmt.Errorf("prefetch corrompido: %v", r)
		}
	}()
	le := binary.LittleEndian
	comprimido := false
	if len(b) >= 8 && string(b[:3]) == "MAM" {
		if b[3]&0x0F != 4 {
			return nil, fmt.Errorf("formato de compressão MAM %d não suportado", b[3]&0x0F)
		}
		ini := 8
		if b[3]&0x80 != 0 {
			ini = 12 // CRC32 depois do tamanho
		}
		if len(b) < ini {
			return nil, errors.New("arquivo MAM truncado")
		}
		if b, err = DescomprimirXpressHuffman(b[ini:], int(le.Uint32(b[4:]))); err != nil {
			return nil, fmt.Errorf("descomprimindo MAM: %w", err)
		}
		comprimido = true
	}
	if len(b) < 84 || string(b[4:8]) != "SCCA" {
		return nil, errors.New("não é um arquivo Prefetch (assinatura SCCA ausente)")
	}
	pf = &Prefetch{Versao: int(le.Uint32(b)), Comprimido: comprimido}
	l, ok := layouts[pf.Versao]
	if !ok {
		return nil, fmt.Errorf("versão de Prefetch %d desconhecida", pf.Versao)
	}
	pf.Tamanho = le.Uint32(b[12:])
	pf.Executavel = utf16z(b[16:76])
	pf.Hash = fmt.Sprintf("%08X", le.Uint32(b[76:]))
	info := b[84 : 84+l.infoTam]
	nomesOff, nomesTam := int(le.Uint32(info[16:])), int(le.Uint32(info[20:]))
	volOff, volQtd, volTam := int(le.Uint32(info[24:])), int(le.Uint32(info[28:])), int(le.Uint32(info[32:]))
	for i := 0; i < l.ultQtd; i++ {
		v := le.Uint64(info[l.ultOff+8*i:])
		if v == 0 {
			continue
		}
		if t := filetime(v); !t.IsZero() {
			pf.UltimasExec = append(pf.UltimasExec, t)
		}
	}
	pf.Execucoes = int(le.Uint32(info[l.execOff:]))
	if l.execPodeMover && le.Uint32(info[l.execOff-4:]) != 0 {
		// versões recentes do Windows 10/11 moveram o contador 8 bytes para trás
		pf.Execucoes = int(le.Uint32(info[l.execOff-8:]))
	}
	if nomesOff > 0 && nomesOff+nomesTam <= len(b) {
		for _, s := range strings.Split(utf16s(b[nomesOff:nomesOff+nomesTam]), "\x00") {
			if s != "" {
				pf.Arquivos = append(pf.Arquivos, s)
			}
		}
	}
	if volQtd > 64 || volOff+volTam > len(b) {
		return pf, errors.New("informação de volumes inválida")
	}
	vols := b[volOff : volOff+volTam]
	for j := 0; j < volQtd; j++ {
		e := vols[j*l.volTam : (j+1)*l.volTam]
		dOff, dQtd := int(le.Uint32(e)), int(le.Uint32(e[4:]))
		v := Volume{Criacao: filetime(le.Uint64(e[8:])), Serial: fmt.Sprintf("%X", le.Uint32(e[16:]))}
		if dOff+2*dQtd <= len(vols) {
			v.Dispositivo = utf16z(vols[dOff : dOff+2*dQtd])
		}
		dirOff, dirQtd := int(le.Uint32(e[28:])), int(le.Uint32(e[32:]))
		p := volOff + dirOff
		for k := 0; k < dirQtd && k < 100000 && p+2 <= len(b); k++ {
			n := int(le.Uint16(b[p:]))
			p += 2
			if p+2*n > len(b) {
				break
			}
			v.Diretorios = append(v.Diretorios, utf16s(b[p:p+2*n]))
			p += 2*n + 2
		}
		pf.Volumes = append(pf.Volumes, v)
	}
	return pf, nil
}

// UltimaExecucao devolve o horário mais recente de execução (zero se não houver).
func (p *Prefetch) UltimaExecucao() time.Time {
	var t time.Time
	for _, x := range p.UltimasExec {
		if x.After(t) {
			t = x
		}
	}
	return t
}

// Caminho devolve o caminho completo do executável, se constar na lista de
// arquivos referenciados (o nome no cabeçalho é truncado em 29 caracteres).
func (p *Prefetch) Caminho() string {
	nome := strings.ToUpper(p.Executavel)
	for _, a := range p.Arquivos {
		base := a[strings.LastIndex(a, `\`)+1:]
		if strings.ToUpper(base) == nome || (len(nome) == 29 && strings.HasPrefix(strings.ToUpper(base), nome)) {
			return a
		}
	}
	return ""
}

func filetime(v uint64) time.Time {
	const epoca = 116444736000000000
	if v <= epoca || v > 0x7FFFFFFFFFFFFFFF {
		return time.Time{}
	}
	d := v - epoca
	return time.Unix(int64(d/1e7), int64(d%1e7)*100).UTC()
}

func utf16s(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func utf16z(b []byte) string {
	s := utf16s(b)
	if i := strings.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	return s
}
