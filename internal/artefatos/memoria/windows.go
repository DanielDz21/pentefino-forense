package memoria

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

// Leitura da memória do Windows (experimental, x86-64). A imagem é a bruta do
// WinPmem: a posição no arquivo é o endereço físico. O que muda de uma
// compilação do kernel para outra (posição dos campos, endereço dos símbolos)
// vem do PerfilWindows, tirado do PDB daquele kernel.
//
// Caminho: uma varredura acha, na memória física, as tabelas de páginas (pela
// entrada que aponta para a própria tabela) e a identificação do PDB do
// kernel; com o perfil certo, o kernel é localizado na memória virtual e
// conferido (o processo inicial tem de ser o System, PID 4). Daí saem a lista
// de processos ativos e, de cada um, as regiões de memória (árvore de VADs).
// Uma segunda varredura procura estruturas de processo fora dessa lista.

const (
	blocoVarredura   = 4 << 20
	maxDTBs          = 4096
	maxDTBsTentados  = 16
	maxProcessosWin  = 1 << 16
	maxVADs          = 1 << 17
	maxTextoWin      = 4096
	mascaraQuadro    = 0x0000fffffffff000
	inicioKernelWin  = 0xffff800000000000
	fileTime2000     = 125911584000000000 // 2000-01-01, em intervalos de 100 ns desde 1601
	fileTime2100     = 157469184000000000
	maxPaginasKernel = 32 << 8 // 32 MiB para trás, em páginas
	maxTabelasKernel = 1 << 18
)

// nomesPDBKernel são os nomes que o PDB do kernel tem nas compilações de 64 bits.
var nomesPDBKernel = [][]byte{[]byte("ntkrnlmp.pdb\x00"), []byte("ntoskrnl.pdb\x00")}

// VarreduraWindows é o resultado da primeira passada pela imagem.
type VarreduraWindows struct {
	DTBs      []uint64            // endereços físicos de tabelas de páginas de primeiro nível
	Kernels   []string            // identificações de PDB do kernel encontradas, a mais frequente primeiro
	Registros map[string][]uint64 // onde, na memória física, está cada identificação
}

// porBlocos percorre a imagem em blocos alinhados à página; cada bloco vem com
// uma sobra do bloco seguinte, para o que atravessa a divisa.
func (i *Imagem) porBlocos(sobra uint64, f func(fis uint64, b []byte, util int) bool) error {
	buf := make([]byte, blocoVarredura+sobra)
	for _, fx := range i.Faixas {
		for pos := uint64(0); pos < fx.Tamanho; pos += blocoVarredura {
			n := fx.Tamanho - pos
			util := n
			if util > blocoVarredura {
				util = blocoVarredura
			}
			if n > blocoVarredura+sobra {
				n = blocoVarredura + sobra
			}
			if _, err := i.r.ReadAt(buf[:n], fx.posicao+int64(pos)); err != nil {
				return fmt.Errorf("leitura da imagem: %w", err)
			}
			if !f(fx.Inicio+pos, buf[:n], int(util)) {
				return nil
			}
		}
	}
	return nil
}

// VarrerWindows faz a primeira passada: tabelas de páginas e identificação do kernel.
func VarrerWindows(img *Imagem) (*VarreduraWindows, error) {
	v := &VarreduraWindows{Registros: map[string][]uint64{}}
	vezes := map[string]int{}
	err := img.porBlocos(TamPagina, func(fis uint64, b []byte, util int) bool {
		if fis%TamPagina == 0 {
			for p := 0; p+TamPagina <= util && len(v.DTBs) < maxDTBs; p += TamPagina {
				quadro := fis + uint64(p)
				for i := 256; i < 512; i++ {
					if e := binary.LittleEndian.Uint64(b[p+8*i:]); e&1 == 1 && e&mascaraQuadro == quadro {
						v.DTBs = append(v.DTBs, quadro)
						break
					}
				}
			}
		}
		for p := 0; ; {
			k := bytes.Index(b[p:], []byte("RSDS"))
			if k < 0 || p+k >= util {
				break
			}
			p += k
			if p+24+13 <= len(b) {
				for _, nome := range nomesPDBKernel {
					if bytes.HasPrefix(b[p+24:], nome) {
						id := IdentidadePDB(b[p+4:p+20], binary.LittleEndian.Uint32(b[p+20:]))
						if vezes[id]++; len(v.Registros[id]) < 32 {
							v.Registros[id] = append(v.Registros[id], fis+uint64(p))
						}
					}
				}
			}
			p += 4
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	for id := range vezes {
		v.Kernels = append(v.Kernels, id)
	}
	sort.Slice(v.Kernels, func(a, b int) bool {
		if vezes[v.Kernels[a]] != vezes[v.Kernels[b]] {
			return vezes[v.Kernels[a]] > vezes[v.Kernels[b]]
		}
		return v.Kernels[a] < v.Kernels[b]
	})
	return v, nil
}

// Windows é um kernel do Windows localizado dentro de uma imagem.
type Windows struct {
	img     *Imagem
	pf      *PerfilWindows
	dtb     uint64 // tabela de páginas do processo System
	Base    uint64 // endereço virtual do kernel
	tabelas map[uint64]*[512]uint64
}

// RegiaoWindows é uma região de memória de um processo (um VAD).
type RegiaoWindows struct {
	Inicio, Fim uint64
	Protecao    string // a da reserva, como "rw-" ou "rwx"; mudança posterior de proteção não aparece aqui
	Privada     bool   // memória do próprio processo, sem arquivo nem seção compartilhada
	Arquivo     string
}

// ProcessoWindows é um processo lido da memória.
type ProcessoWindows struct {
	PID, PPID      uint64
	Nome           string // até 15 letras, como o kernel guarda
	Criacao        time.Time
	Saida          time.Time // zero se o processo não tinha terminado
	Threads        uint32
	Executavel     string // caminho com o nome de dispositivo do kernel (\Device\HarddiskVolume2\...)
	LinhaDeComando string
	Regioes        []RegiaoWindows
	NaLista        bool // está na lista de processos ativos do kernel
	Avisos         []string

	dtb, peb, vad uint64
	fisico        uint64 // onde a varredura achou a estrutura; 0 nos processos da lista
}

func (w *Windows) c(nome string) uint64 { return w.pf.Campos[nome].Deslocamento }

func (w *Windows) tabela(fis uint64) (*[512]uint64, error) {
	if t, ok := w.tabelas[fis]; ok {
		return t, nil
	}
	var b [TamPagina]byte
	if err := w.img.LerFisico(fis, b[:]); err != nil {
		return nil, err
	}
	t := new([512]uint64)
	for i := range t {
		t[i] = binary.LittleEndian.Uint64(b[8*i:])
	}
	if len(w.tabelas) > 1<<14 {
		w.tabelas = map[uint64]*[512]uint64{}
	}
	w.tabelas[fis] = t
	return t, nil
}

// presente diz se a entrada aponta para uma página que está na memória: válida,
// ou em transição (o Windows tirou do processo, mas o conteúdo continua lá).
func presenteWin(e uint64) bool { return e&1 == 1 || (e&(1<<11) != 0 && e&(1<<10) == 0) }

var errNaoMapeadoWin = errors.New("endereço virtual sem página na memória")

func (w *Windows) traduzir(dtb, v uint64) (uint64, error) { return w.traduzirN(dtb, v, true) }

// traduzirN traduz um endereço virtual. Com seguirPrototipo, a entrada que
// não está presente e aponta para uma entrada protótipo (página de seção
// compartilhada, como a de um driver ou de uma DLL) é seguida uma vez: o
// protótipo fica na memória do kernel e diz onde a página está.
func (w *Windows) traduzirN(dtb, v uint64, seguirPrototipo bool) (uint64, error) {
	if alto := v >> 47; alto != 0 && alto != 0x1ffff {
		return 0, errNaoMapeadoWin
	}
	fis := dtb & mascaraQuadro
	for nivel := 3; nivel >= 0; nivel-- {
		t, err := w.tabela(fis)
		if err != nil {
			return 0, err
		}
		e := t[(v>>(12+9*uint(nivel)))&511]
		if !presenteWin(e) && nivel == 0 && seguirPrototipo && e&1 == 0 && e&(1<<10) != 0 {
			// entrada no formato protótipo: os 48 bits de cima são o endereço
			if proto := uint64(int64(e) >> 16); proto >= inicioKernelWin && proto%8 == 0 {
				if pf, err := w.traduzirN(w.dtb, proto, false); err == nil {
					var b [8]byte
					if w.img.LerFisico(pf, b[:]) == nil {
						e = binary.LittleEndian.Uint64(b[:])
					}
				}
			}
		}
		if !presenteWin(e) {
			return 0, errNaoMapeadoWin
		}
		fis = e & mascaraQuadro
		if nivel == 0 {
			break
		}
		if e&1 == 1 && e&(1<<7) != 0 && (nivel == 2 || nivel == 1) { // página grande: 1 GiB ou 2 MiB
			m := uint64(1)<<(12+9*uint(nivel)) - 1
			return fis&^m | v&m, nil
		}
	}
	return fis | v&(TamPagina-1), nil
}

func (w *Windows) ler(dtb, v uint64, b []byte) error {
	for len(b) > 0 {
		fis, err := w.traduzir(dtb, v)
		if err != nil {
			return err
		}
		n := TamPagina - v&(TamPagina-1)
		if n > uint64(len(b)) {
			n = uint64(len(b))
		}
		if err := w.img.LerFisico(fis, b[:n]); err != nil {
			return err
		}
		b, v = b[n:], v+n
	}
	return nil
}

func (w *Windows) u64(dtb, v uint64) (uint64, error) {
	var b [8]byte
	if err := w.ler(dtb, v, b[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b[:]), nil
}

// texto lê uma UNICODE_STRING (tamanho em bytes, ponteiro para UTF-16).
func (w *Windows) texto(dtb, v uint64) string {
	var cab [16]byte
	if w.ler(dtb, v, cab[:]) != nil {
		return ""
	}
	n := uint64(binary.LittleEndian.Uint16(cab[:]))
	if n == 0 || n > maxTextoWin*2 {
		return ""
	}
	b := make([]byte, n&^1)
	if w.ler(dtb, binary.LittleEndian.Uint64(cab[8:]), b) != nil {
		return ""
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	// há linha de comando com zeros no meio (argumentos separados por zero)
	return strings.TrimSpace(strings.ReplaceAll(string(utf16.Decode(u)), "\x00", " "))
}

// AbrirWindows localiza o kernel descrito pelo perfil. Dá erro se nenhuma
// tabela de páginas levar a um kernel com aquela identificação e a um processo
// inicial válido: melhor não ler do que ler com os números de outro kernel.
func AbrirWindows(img *Imagem, v *VarreduraWindows, pf *PerfilWindows) (*Windows, error) {
	if err := pf.Conferir(); err != nil {
		return nil, err
	}
	if v == nil || len(v.DTBs) == 0 {
		return nil, errors.New("nenhuma tabela de páginas do Windows encontrada na imagem")
	}
	if len(v.Registros[pf.GUID]) == 0 {
		return nil, fmt.Errorf("a imagem não tem um kernel com a identificação %s (o perfil de símbolos é de outra compilação)", pf.GUID)
	}
	w := &Windows{img: img, pf: pf, tabelas: map[uint64]*[512]uint64{}}
	tentados := 0
	for _, dtb := range v.DTBs {
		if tentados >= maxDTBsTentados {
			break
		}
		base, ok := w.acharKernel(dtb, v.Registros[pf.GUID])
		if !ok {
			tentados++
			continue
		}
		// o processo inicial tem de ser o System
		inicial, err := w.u64(dtb, base+pf.Simbolos["PsInitialSystemProcess"])
		if err != nil || inicial < inicioKernelWin {
			tentados++
			continue
		}
		w.dtb, w.Base = dtb, base
		p, ok := w.processo(func(d uint64, b []byte) error { return w.ler(dtb, inicial+d, b) })
		if !ok || p.PID != 4 || p.Nome != "System" {
			tentados++
			continue
		}
		w.dtb = p.dtb // a tabela do próprio System
		return w, nil
	}
	return nil, fmt.Errorf("kernel %s não localizado na imagem (o perfil de símbolos é de outra compilação, ou a imagem está incompleta)", pf.GUID)
}

// acharKernel procura o kernel a partir de onde a varredura viu, na memória
// física, o registro de identificação do PDB: percorre as tabelas de páginas
// da metade do kernel até achar o endereço virtual que mapeia aquela página e
// volta, página a página, até o começo do executável.
func (w *Windows) acharKernel(dtb uint64, registros []uint64) (uint64, bool) {
	var virtuais []uint64
	tabelasVistas := map[uint64]bool{}
	var descer func(fis uint64, nivel int, v uint64)
	descer = func(fis uint64, nivel int, v uint64) {
		if tabelasVistas[fis] || len(tabelasVistas) > maxTabelasKernel {
			return
		}
		tabelasVistas[fis] = true
		t, err := w.tabela(fis)
		if err != nil {
			return
		}
		ini := 0
		if nivel == 3 {
			ini = 256
		}
		for i := ini; i < 512; i++ {
			e := t[i]
			if e&1 == 0 {
				continue
			}
			end := v | uint64(i)<<(12+9*uint(nivel))
			if nivel == 3 {
				end |= 0xffff000000000000
			}
			if nivel > 0 && e&(1<<7) == 0 {
				descer(e&mascaraQuadro, nivel-1, end)
				continue
			}
			if nivel == 3 {
				continue
			}
			tam := uint64(1) << (12 + 9*uint(nivel))
			quadro := e & mascaraQuadro &^ (tam - 1)
			for _, r := range registros {
				if r >= quadro && r < quadro+tam && len(virtuais) < 64 {
					virtuais = append(virtuais, end+(r-quadro))
				}
			}
		}
	}
	descer(dtb&mascaraQuadro, 3, 0)
	var mz [2]byte
	for _, v := range virtuais {
		for base, n := v&^(TamPagina-1), 0; n < maxPaginasKernel && base >= inicioKernelWin; base, n = base-TamPagina, n+1 {
			if w.ler(dtb, base, mz[:]) == nil && mz[0] == 'M' && mz[1] == 'Z' && w.ehOKernel(dtb, base) {
				return base, true
			}
		}
	}
	return 0, false
}

// ehOKernel confere se o executável carregado em base tem a identificação de PDB do perfil.
func (w *Windows) ehOKernel(dtb, base uint64) bool {
	var cab [TamPagina]byte
	if w.ler(dtb, base, cab[:]) != nil {
		return false
	}
	pe := uint64(binary.LittleEndian.Uint32(cab[0x3c:]))
	if pe > TamPagina-0x108 || string(cab[pe:pe+4]) != "PE\x00\x00" || binary.LittleEndian.Uint16(cab[pe+24:]) != 0x20b {
		return false
	}
	rva, tam := uint64(binary.LittleEndian.Uint32(cab[pe+24+112+6*8:])), uint64(binary.LittleEndian.Uint32(cab[pe+24+112+6*8+4:]))
	if rva == 0 || tam < 28 || tam > 28*16 {
		return false
	}
	dir := make([]byte, tam)
	if w.ler(dtb, base+rva, dir) != nil {
		return false
	}
	for o := uint64(0); o+28 <= tam; o += 28 {
		if binary.LittleEndian.Uint32(dir[o+12:]) != 2 { // só o registro CodeView
			continue
		}
		var cv [24]byte
		if w.ler(dtb, base+uint64(binary.LittleEndian.Uint32(dir[o+20:])), cv[:]) != nil || string(cv[:4]) != "RSDS" {
			continue
		}
		if IdentidadePDB(cv[4:20], binary.LittleEndian.Uint32(cv[20:])) == w.pf.GUID {
			return true
		}
	}
	return false
}

func horaWindows(ft uint64) time.Time {
	if ft < fileTime2000 || ft > fileTime2100 {
		return time.Time{}
	}
	return time.Unix(0, 0).Add(time.Duration(ft-116444736000000000) * 100).UTC()
}

// processo interpreta uma estrutura de processo (EPROCESS) lida por le, que
// recebe o deslocamento dentro da estrutura. Devolve ok=false se os campos não
// têm cara de processo.
func (w *Windows) processo(le func(desl uint64, b []byte) error) (ProcessoWindows, bool) {
	var p ProcessoWindows
	var b [16]byte
	q := func(campo string) (uint64, bool) {
		if le(w.c(campo), b[:8]) != nil {
			return 0, false
		}
		return binary.LittleEndian.Uint64(b[:8]), true
	}
	if le(0, b[:1]) != nil || b[0] != 3 { // tipo do objeto no cabeçalho: processo
		return p, false
	}
	var ok bool
	if p.PID, ok = q("_EPROCESS.UniqueProcessId"); !ok || p.PID > 1<<26 || p.PID%4 != 0 {
		return p, false
	}
	if p.dtb, ok = q("_KPROCESS.DirectoryTableBase"); !ok || p.dtb&mascaraQuadro == 0 || p.dtb > 1<<48 {
		return p, false
	}
	if le(w.c("_EPROCESS.ActiveProcessLinks"), b[:16]) != nil || binary.LittleEndian.Uint64(b[:8]) < inicioKernelWin || binary.LittleEndian.Uint64(b[8:]) < inicioKernelWin {
		return p, false
	}
	var nome [15]byte
	if le(w.c("_EPROCESS.ImageFileName"), nome[:]) != nil {
		return p, false
	}
	n := bytes.IndexByte(nome[:], 0)
	if n < 0 {
		n = len(nome)
	}
	if n == 0 {
		return p, false
	}
	for i, ch := range nome {
		if (i < n && (ch < 0x20 || ch > 0x7e)) || (i >= n && ch != 0) {
			return p, false
		}
	}
	p.Nome = string(nome[:n])
	criacao, ok1 := q("_EPROCESS.CreateTime")
	saida, ok2 := q("_EPROCESS.ExitTime")
	if !ok1 || !ok2 || horaWindows(criacao).IsZero() || (saida != 0 && horaWindows(saida).IsZero()) {
		return p, false
	}
	p.Criacao, p.Saida = horaWindows(criacao), horaWindows(saida)
	if p.peb, ok = q("_EPROCESS.Peb"); !ok || p.peb >= inicioKernelWin {
		return p, false
	}
	if p.vad, ok = q("_EPROCESS.VadRoot"); !ok || (p.vad != 0 && p.vad < inicioKernelWin) {
		return p, false
	}
	p.PPID, _ = q("_EPROCESS.InheritedFromUniqueProcessId")
	if le(w.c("_EPROCESS.ActiveThreads"), b[:4]) == nil {
		p.Threads = binary.LittleEndian.Uint32(b[:4])
	}
	if ptr, ok := q("_EPROCESS.SeAuditProcessCreationInfo"); ok && ptr >= inicioKernelWin {
		p.Executavel = w.texto(w.dtb, ptr)
	}
	return p, true
}

// detalhar completa o processo com o que fica na memória dele: linha de
// comando e regiões.
func (w *Windows) detalhar(p *ProcessoWindows, comRegioes bool) {
	if p.peb != 0 && p.Saida.IsZero() {
		if par, err := w.u64(p.dtb, p.peb+w.c("_PEB.ProcessParameters")); err == nil && par != 0 && par < inicioKernelWin {
			p.LinhaDeComando = w.texto(p.dtb, par+w.c("_RTL_USER_PROCESS_PARAMETERS.CommandLine"))
			if p.Executavel == "" {
				p.Executavel = w.texto(p.dtb, par+w.c("_RTL_USER_PROCESS_PARAMETERS.ImagePathName"))
			}
		}
	}
	if comRegioes && p.vad != 0 && p.Saida.IsZero() {
		rs, completo := w.regioes(p.vad)
		p.Regioes = rs
		if !completo {
			p.Avisos = append(p.Avisos, "parte das regiões de memória não pôde ser lida")
		}
	}
}

// protecoesWin traduz o número de proteção do VAD.
var protecoesWin = [8]string{"---", "r--", "--x", "r-x", "rw-", "rw-", "rwx", "rwx"}

func (w *Windows) regioes(raiz uint64) ([]RegiaoWindows, bool) {
	var out []RegiaoWindows
	completo := true
	vistos := map[uint64]bool{}
	pilha := []uint64{raiz}
	bits := func(v uint64, c CampoPDB) uint64 { return v >> (c.Bit & 63) & (1<<(c.Bits&63) - 1) }
	cProt, cPriv := w.pf.Campos["_MMVAD_SHORT.u.VadFlags.Protection"], w.pf.Campos["_MMVAD_SHORT.u.VadFlags.PrivateMemory"]
	altoIni, temAlto := w.pf.Campos["_MMVAD_SHORT.StartingVpnHigh"]
	altoFim := w.pf.Campos["_MMVAD_SHORT.EndingVpnHigh"]
	var b8 [8]byte
	for len(pilha) > 0 {
		no := pilha[len(pilha)-1]
		pilha = pilha[:len(pilha)-1]
		if no == 0 || vistos[no] {
			continue
		}
		if no < inicioKernelWin || len(vistos) >= maxVADs {
			completo = false
			continue
		}
		vistos[no] = true
		// cada campo é lido na sua posição: o perfil pode vir de um arquivo da equipe
		campo := func(c CampoPDB, n int) (uint64, bool) {
			if w.ler(w.dtb, no+c.Deslocamento, b8[:n]) != nil {
				return 0, false
			}
			var x uint64
			for i := n - 1; i >= 0; i-- {
				x = x<<8 | uint64(b8[i])
			}
			return x, true
		}
		esq, ok1 := campo(w.pf.Campos["_RTL_BALANCED_NODE.Left"], 8)
		dir, ok2 := campo(w.pf.Campos["_RTL_BALANCED_NODE.Right"], 8)
		ini, ok3 := campo(w.pf.Campos["_MMVAD_SHORT.StartingVpn"], 4)
		fim, ok4 := campo(w.pf.Campos["_MMVAD_SHORT.EndingVpn"], 4)
		prot, ok5 := campo(cProt, 4)
		priv, ok6 := campo(cPriv, 4)
		if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6) {
			completo = false
			continue
		}
		pilha = append(pilha, esq, dir)
		if temAlto {
			a1, _ := campo(altoIni, 1)
			a2, _ := campo(altoFim, 1)
			ini, fim = ini|a1<<32, fim|a2<<32
		}
		if fim < ini {
			completo = false
			continue
		}
		r := RegiaoWindows{Inicio: ini << 12, Fim: (fim + 1) << 12, Protecao: protecoesWin[bits(prot, cProt)&7], Privada: bits(priv, cPriv) != 0}
		if !r.Privada {
			if sub, err := w.u64(w.dtb, no+w.c("_MMVAD.Subsection")); err == nil && sub >= inicioKernelWin {
				if ca, err := w.u64(w.dtb, sub+w.c("_SUBSECTION.ControlArea")); err == nil && ca >= inicioKernelWin {
					if arq, err := w.u64(w.dtb, ca+w.c("_CONTROL_AREA.FilePointer")); err == nil && arq&^0xf >= inicioKernelWin {
						r.Arquivo = w.texto(w.dtb, arq&^0xf+w.c("_FILE_OBJECT.FileName"))
					}
				}
			}
		}
		out = append(out, r)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Inicio < out[b].Inicio })
	return out, completo
}

// Processos devolve os processos da lista de ativos do kernel.
func (w *Windows) Processos(comRegioes bool) ([]ProcessoWindows, error) {
	cabeca := w.Base + w.pf.Simbolos["PsActiveProcessHead"]
	elo := w.c("_EPROCESS.ActiveProcessLinks")
	atual, err := w.u64(w.dtb, cabeca)
	if err != nil {
		return nil, fmt.Errorf("lista de processos ilegível: %w", err)
	}
	var out []ProcessoWindows
	vistos := map[uint64]bool{}
	for atual != cabeca {
		if atual < inicioKernelWin || vistos[atual] || len(out) >= maxProcessosWin {
			return out, errors.New("lista de processos corrompida; o que foi lido até ali está no resultado")
		}
		vistos[atual] = true
		eproc := atual - elo
		p, ok := w.processo(func(d uint64, b []byte) error { return w.ler(w.dtb, eproc+d, b) })
		if !ok {
			return out, errors.New("lista de processos aponta para o que não é processo; o que foi lido até ali está no resultado")
		}
		p.NaLista = true
		w.detalhar(&p, comRegioes)
		out = append(out, p)
		if atual, err = w.u64(w.dtb, atual); err != nil {
			return out, fmt.Errorf("lista de processos interrompida: %w", err)
		}
	}
	return out, nil
}

// VarrerProcessos procura estruturas de processo na memória física inteira,
// sem passar pela lista do kernel. Devolve as que não estão em naLista
// (comparadas por PID e hora de criação): processos já terminados cuja
// estrutura ainda não foi reaproveitada e, o que interessa, processos ativos
// tirados da lista.
func (w *Windows) VarrerProcessos(naLista []ProcessoWindows, comRegioes bool) ([]ProcessoWindows, error) {
	type chave struct {
		pid uint64
		t   int64
	}
	tem := map[chave]bool{}
	for _, p := range naLista {
		tem[chave{p.PID, p.Criacao.UnixNano()}] = true
	}
	var out []ProcessoWindows
	err := w.img.porBlocos(TamPagina, func(fis uint64, b []byte, util int) bool {
		for o := 0; o < util; o += 16 {
			if b[o] != 3 {
				continue
			}
			p, ok := w.processo(func(d uint64, dst []byte) error {
				if uint64(o)+d+uint64(len(dst)) > uint64(len(b)) {
					return ErrAusente
				}
				copy(dst, b[uint64(o)+d:])
				return nil
			})
			if !ok || tem[chave{p.PID, p.Criacao.UnixNano()}] {
				continue
			}
			tem[chave{p.PID, p.Criacao.UnixNano()}] = true
			p.fisico = fis + uint64(o)
			w.detalhar(&p, comRegioes)
			out = append(out, p)
		}
		return len(out) < maxProcessosWin
	})
	return out, err
}
