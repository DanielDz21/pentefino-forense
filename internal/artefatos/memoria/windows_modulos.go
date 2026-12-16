package memoria

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf16"
)

// Módulos do kernel do Windows (o kernel, a HAL e os drivers) e conteúdo de
// regiões de memória dos processos.
//
// Cada módulo carregado tem um registro (KLDR_DATA_TABLE_ENTRY) encadeado na
// lista PsLoadedModuleList, que é a que o Windows percorre quando alguém pede
// a relação de drivers. Um rootkit de kernel tira o próprio registro dessa
// lista. Por isso há dois caminhos: a lista, e uma varredura da memória física
// atrás de registros que não estão nela.

const (
	maxModulosWin    = 4096
	maxImagemModulo  = 1 << 30
	maxNomeModuloWin = 256
	maxPaginasModulo = 4096 // quantas páginas da faixa de um módulo são consultadas
)

// ModuloWindows é um módulo do kernel lido da memória.
type ModuloWindows struct {
	Nome      string // ntoskrnl.exe, tcpip.sys
	Caminho   string // como o kernel guarda: \SystemRoot\System32\drivers\tcpip.sys
	Base      uint64
	Tamanho   uint64
	NaLista   bool // está na lista de módulos carregados do kernel
	Carregado bool // o módulo continua na memória: na base há um executável do mesmo tamanho, ou, se o cabeçalho foi para o disco, a faixa ainda tem página

	fisico uint64 // onde a varredura achou o registro; 0 nos módulos da lista
}

// Escondido: o registro existe, o módulo continua carregado e a lista do
// kernel não o mostra.
func (m ModuloWindows) Escondido() bool { return !m.NaLista && m.Carregado }

// textoDe lê uma UNICODE_STRING cujo cabeçalho (16 bytes) já veio em cab. O
// texto fica na memória do kernel.
func (w *Windows) textoDe(cab []byte, max uint64) (string, bool) {
	n, cap, ptr := uint64(binary.LittleEndian.Uint16(cab)), uint64(binary.LittleEndian.Uint16(cab[2:])), binary.LittleEndian.Uint64(cab[8:])
	if n == 0 && ptr == 0 {
		return "", true
	}
	if n == 0 || n%2 != 0 || n > max*2 || cap < n || ptr < inicioKernelWin {
		return "", false
	}
	b := make([]byte, n)
	if w.ler(w.dtb, ptr, b) != nil {
		return "", false
	}
	u := make([]uint16, n/2)
	for i := range u {
		if u[i] = binary.LittleEndian.Uint16(b[2*i:]); u[i] < 0x20 || u[i] == 0x7f {
			return "", false
		}
	}
	return string(utf16.Decode(u)), true
}

// modulo interpreta um registro de módulo lido por le, que recebe o
// deslocamento dentro da estrutura. Devolve ok=false se os campos não têm cara
// de módulo do kernel.
func (w *Windows) modulo(le func(desl uint64, b []byte) error) (ModuloWindows, bool) {
	var m ModuloWindows
	var b [16]byte
	if le(w.c("_KLDR_DATA_TABLE_ENTRY.InLoadOrderLinks"), b[:]) != nil || binary.LittleEndian.Uint64(b[:8]) < inicioKernelWin || binary.LittleEndian.Uint64(b[8:]) < inicioKernelWin {
		return m, false
	}
	if le(w.c("_KLDR_DATA_TABLE_ENTRY.DllBase"), b[:8]) != nil {
		return m, false
	}
	if m.Base = binary.LittleEndian.Uint64(b[:8]); m.Base < inicioKernelWin || m.Base%TamPagina != 0 {
		return m, false
	}
	if le(w.c("_KLDR_DATA_TABLE_ENTRY.SizeOfImage"), b[:4]) != nil {
		return m, false
	}
	if m.Tamanho = uint64(binary.LittleEndian.Uint32(b[:4])); m.Tamanho < TamPagina || m.Tamanho > maxImagemModulo {
		return m, false
	}
	if le(w.c("_KLDR_DATA_TABLE_ENTRY.BaseDllName"), b[:]) != nil {
		return m, false
	}
	var ok bool
	if m.Nome, ok = w.textoDe(b[:], maxNomeModuloWin); !ok || m.Nome == "" || strings.ContainsAny(m.Nome, `\/:*?"<>|`) {
		return m, false
	}
	if le(w.c("_KLDR_DATA_TABLE_ENTRY.FullDllName"), b[:]) == nil {
		m.Caminho, _ = w.textoDe(b[:], maxTextoWin)
	}
	return m, true
}

// carregado confere se o módulo continua na memória. O normal é haver na base
// um executável com o tamanho que o registro diz. Driver que pode ir para o
// arquivo de paginação às vezes está sem o cabeçalho na memória: aí vale
// haver alguma página na faixa do módulo. Módulo descarregado tem a faixa sem
// página nenhuma, ou com outro executável.
func (w *Windows) carregado(m ModuloWindows) bool {
	var cab [TamPagina]byte
	if w.ler(w.dtb, m.Base, cab[:]) != nil {
		for o := uint64(TamPagina); o < m.Tamanho && o < maxPaginasModulo*TamPagina; o += TamPagina {
			if _, err := w.traduzir(w.dtb, m.Base+o); err == nil {
				return true
			}
		}
		return false
	}
	if cab[0] != 'M' || cab[1] != 'Z' {
		return false
	}
	pe := uint64(binary.LittleEndian.Uint32(cab[0x3c:]))
	if pe > TamPagina-0x60 || string(cab[pe:pe+4]) != "PE\x00\x00" {
		return false
	}
	return uint64(binary.LittleEndian.Uint32(cab[pe+24+56:])) == m.Tamanho
}

// Modulos devolve os módulos da lista de carregados do kernel, na ordem de carga.
func (w *Windows) Modulos() ([]ModuloWindows, error) {
	rva, ok := w.pf.Simbolos["PsLoadedModuleList"]
	if !ok {
		return nil, errors.New("o perfil de símbolos não tem a lista de módulos do kernel; gere o perfil de novo com \"pentefino simbolos\"")
	}
	cabeca := w.Base + rva
	elo := w.c("_KLDR_DATA_TABLE_ENTRY.InLoadOrderLinks")
	atual, err := w.u64(w.dtb, cabeca)
	if err != nil {
		return nil, fmt.Errorf("lista de módulos do kernel ilegível: %w", err)
	}
	var out []ModuloWindows
	vistos := map[uint64]bool{}
	for atual != cabeca {
		if atual < inicioKernelWin || vistos[atual] || len(out) >= maxModulosWin {
			return out, errors.New("lista de módulos do kernel corrompida; o que foi lido até ali está no resultado")
		}
		vistos[atual] = true
		reg := atual - elo
		m, ok := w.modulo(func(d uint64, b []byte) error { return w.ler(w.dtb, reg+d, b) })
		if !ok {
			return out, errors.New("lista de módulos do kernel aponta para o que não é módulo; o que foi lido até ali está no resultado")
		}
		m.NaLista, m.Carregado = true, w.carregado(m)
		out = append(out, m)
		if atual, err = w.u64(w.dtb, atual); err != nil {
			return out, fmt.Errorf("lista de módulos do kernel interrompida: %w", err)
		}
	}
	return out, nil
}

// extensoesDeModulo são as que um módulo do kernel tem.
var extensoesDeModulo = []string{".sys", ".dll", ".exe"}

// VarrerModulos procura registros de módulo na memória física inteira, sem
// passar pela lista do kernel. Devolve os que não estão em naLista (comparados
// pela base): registros de módulos já descarregados, que ficam para trás, e, o
// que interessa, módulos ainda carregados que foram tirados da lista.
func (w *Windows) VarrerModulos(naLista []ModuloWindows) ([]ModuloWindows, error) {
	if _, ok := w.pf.Campos["_KLDR_DATA_TABLE_ENTRY.DllBase"]; !ok {
		return nil, errors.New("o perfil de símbolos não descreve o registro de módulo do kernel")
	}
	tem := map[uint64]bool{}
	for _, m := range naLista {
		tem[m.Base] = true
	}
	type chave struct {
		base uint64
		nome string
	}
	visto := map[chave]bool{}
	dElo, dBase := w.c("_KLDR_DATA_TABLE_ENTRY.InLoadOrderLinks"), w.c("_KLDR_DATA_TABLE_ENTRY.DllBase")
	var out []ModuloWindows
	err := w.img.porBlocos(TamPagina, func(fis uint64, b []byte, util int) bool {
		for o := 0; o < util; o += 16 {
			// filtro rápido antes de interpretar: dois ponteiros do kernel na
			// lista e uma base alinhada à página
			if uint64(o)+dBase+8 > uint64(len(b)) || uint64(o)+dElo+16 > uint64(len(b)) {
				break
			}
			if b[uint64(o)+dElo+7] != 0xff || b[uint64(o)+dElo+15] != 0xff || b[uint64(o)+dBase+7] != 0xff || binary.LittleEndian.Uint16(b[uint64(o)+dBase:])&0xfff != 0 {
				continue
			}
			m, ok := w.modulo(func(d uint64, dst []byte) error {
				if uint64(o)+d+uint64(len(dst)) > uint64(len(b)) {
					return ErrAusente
				}
				copy(dst, b[uint64(o)+d:])
				return nil
			})
			if !ok || tem[m.Base] || visto[chave{m.Base, m.Nome}] {
				continue
			}
			temExt := false
			for _, e := range extensoesDeModulo {
				temExt = temExt || strings.HasSuffix(strings.ToLower(m.Nome), e)
			}
			if !temExt {
				continue
			}
			visto[chave{m.Base, m.Nome}] = true
			m.fisico, m.Carregado = fis+uint64(o), w.carregado(m)
			out = append(out, m)
		}
		return len(out) < maxModulosWin
	})
	sort.Slice(out, func(a, b int) bool { return out[a].Base < out[b].Base })
	return out, err
}

// LerRegiao copia o conteúdo de uma região de memória de um processo, até
// "max" bytes. Página que não está na memória (nunca tocada ou no arquivo de
// paginação) vem zerada; o segundo valor é quantas páginas foram lidas de fato.
func (w *Windows) LerRegiao(p ProcessoWindows, r RegiaoWindows, max uint64) ([]byte, int) {
	if p.dtb == 0 || r.Fim <= r.Inicio || r.Fim > inicioKernelWin {
		return nil, 0
	}
	n := min(r.Fim-r.Inicio, max)
	b := make([]byte, n)
	lidas := 0
	for o := uint64(0); o < n; o += TamPagina {
		if w.ler(p.dtb, r.Inicio+o, b[o:min(o+TamPagina, n)]) == nil {
			lidas++
		}
	}
	return b, lidas
}
