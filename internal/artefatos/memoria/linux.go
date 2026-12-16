package memoria

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Limites dos percursos: uma imagem corrompida, ou de um kernel que mudou de
// desenho, faz o leitor parar com erro, nunca rodar sem fim.
const (
	maxProcessos      = 1 << 17
	maxRegioes        = 1 << 16
	maxNosArvore      = 1 << 16
	maxProfundidade   = 12
	maxComponentes    = 96 // de um caminho de arquivo
	maxLinhaDeComando = 4096
	maxTabelasEmCache = 4096

	enderecoMascara = 0x000ffffffffff000
	presente        = 1
	paginaGrande    = 1 << 7
	pfKthread       = 0x00200000
)

// Regiao é uma área de memória de um processo (uma linha do /proc/PID/maps).
type Regiao struct {
	Inicio, Fim                               uint64
	Leitura, Escrita, Execucao, Compartilhada bool
	Arquivo                                   string // vazio em região anônima
	ArquivoApagado                            bool
}

// Processo é um processo achado na lista do kernel.
type Processo struct {
	PID, PPID         int
	Nome              string // o comm, até 15 letras
	UID               uint32
	DoKernel          bool   // thread do kernel: não tem memória de usuário
	Encerrando        bool   // já terminou e espera o pai recolher
	InicioNs          uint64 // nanossegundos desde a inicialização
	Executavel        string
	ExecutavelApagado bool
	LinhaDeComando    string
	Regioes           []Regiao
	Avisos            []string // o que não pôde ser lido deste processo
	tarefa            uint64   // endereço do task_struct, para as leituras seguintes
	pgd               uint64   // endereço físico da tabela de páginas do processo
}

// Kernel é um kernel Linux localizado dentro de uma imagem.
type Kernel struct {
	img     *Imagem
	t       *Tipos
	s       Simbolos
	delta   uint64 // endereço virtual menos endereço físico, na imagem do kernel
	pgd     uint64 // endereço físico da tabela de páginas do kernel
	niveis  int    // 4 ou 5
	Versao  string // a linha "Linux version ..."
	tabelas map[uint64]*[512]uint64
}

// AbrirKernel localiza o kernel na imagem. Os tipos e os símbolos têm de ser
// da mesma inicialização da máquina: o KASLR muda os endereços a cada boot.
func AbrirKernel(img *Imagem, t *Tipos, s Simbolos) (*Kernel, error) {
	k := &Kernel{img: img, t: t, s: s, tabelas: map[uint64]*[512]uint64{}}
	vBanner, ok1 := s["linux_banner"]
	vTask, ok2 := s["init_task"]
	vPgd, ok3 := s["init_top_pgt"]
	if !ok3 {
		vPgd, ok3 = s["swapper_pg_dir"]
	}
	if !ok1 || !ok2 || !ok3 {
		return nil, errors.New("o kallsyms não tem linux_banner, init_task ou init_top_pgt: não é de um kernel x86-64 completo")
	}
	comm, err := t.Campo("task_struct", "comm")
	if err != nil {
		return nil, err
	}
	// A imagem do kernel é mapeada em linha: achado o texto de versão na
	// memória física, a diferença para o endereço virtual dele vale para todos
	// os símbolos do kernel. A confirmação é o init_task se chamar "swapper".
	const marca = "Linux version "
	bloco := make([]byte, 1<<20)
	nome := make([]byte, 16)
	for _, f := range img.Faixas {
		for base := f.Inicio &^ (TamPagina - 1); base < f.Inicio+f.Tamanho; base += uint64(len(bloco)) {
			n := uint64(len(bloco))
			if resto := f.Inicio + f.Tamanho - base; n > resto {
				n = resto
			}
			if base < f.Inicio || img.LerFisico(base, bloco[:n]) != nil {
				continue
			}
			for p := vBanner & (TamPagina - 1); p+uint64(len(marca)) <= n; p += TamPagina {
				if string(bloco[p:p+uint64(len(marca))]) != marca {
					continue
				}
				delta := vBanner - (base + p)
				if delta&(1<<21-1) != 0 || vTask < delta { // o kernel é carregado alinhado em 2 MiB
					continue
				}
				if img.LerFisico(vTask-delta+comm.Deslocamento, nome) != nil || !bytes.HasPrefix(nome, []byte("swapper")) {
					continue
				}
				k.delta, k.pgd = delta, vPgd-delta
				fim := bytes.IndexAny(bloco[p:min(p+512, n)], "\n\x00")
				if fim < 0 {
					fim = int(min(512, n-p))
				}
				k.Versao = string(bloco[p : p+uint64(fim)])
				for _, niveis := range []int{4, 5} {
					k.niveis = niveis
					if fis, err := k.traduzir(k.pgd, vTask); err == nil && fis == vTask-delta {
						return k, nil
					}
				}
				return nil, errors.New("a tabela de páginas do kernel não confere com os símbolos: o kallsyms é de outra inicialização?")
			}
		}
	}
	return nil, errors.New("kernel não localizado na imagem: o kallsyms não é desta inicialização, ou a imagem não tem a memória do kernel")
}

func (k *Kernel) tabela(fis uint64) (*[512]uint64, error) {
	if t, ok := k.tabelas[fis]; ok {
		return t, nil
	}
	var b [TamPagina]byte
	if err := k.img.LerFisico(fis, b[:]); err != nil {
		return nil, err
	}
	t := new([512]uint64)
	for i := range t {
		t[i] = binary.LittleEndian.Uint64(b[i*8:])
	}
	if len(k.tabelas) >= maxTabelasEmCache {
		clear(k.tabelas)
	}
	k.tabelas[fis] = t
	return t, nil
}

var errNaoMapeado = errors.New("endereço virtual sem página na memória")

// traduzir converte endereço virtual em físico pela tabela de páginas dada.
func (k *Kernel) traduzir(pgd, v uint64) (uint64, error) {
	tab := pgd &^ (TamPagina - 1)
	for nivel := k.niveis; nivel >= 1; nivel-- {
		desloc := uint(12 + 9*(nivel-1))
		t, err := k.tabela(tab)
		if err != nil {
			return 0, err
		}
		e := t[(v>>desloc)&511]
		if e&presente == 0 {
			return 0, errNaoMapeado
		}
		if nivel == 1 {
			return e&enderecoMascara | v&(TamPagina-1), nil
		}
		if e&paginaGrande != 0 && (nivel == 2 || nivel == 3) { // página de 2 MiB ou de 1 GiB
			mascara := uint64(1)<<desloc - 1
			return e&enderecoMascara&^mascara | v&mascara, nil
		}
		tab = e & enderecoMascara
	}
	return 0, errNaoMapeado
}

// ler lê memória virtual pela tabela de páginas dada.
func (k *Kernel) ler(pgd, v uint64, b []byte) error {
	for len(b) > 0 {
		fis, err := k.traduzir(pgd, v)
		if err != nil {
			return err
		}
		n := TamPagina - v&(TamPagina-1)
		if n > uint64(len(b)) {
			n = uint64(len(b))
		}
		if err := k.img.LerFisico(fis, b[:n]); err != nil {
			return err
		}
		b, v = b[n:], v+n
	}
	return nil
}

func doKernel(v uint64) bool { return v >= 0xff00000000000000 }

func (k *Kernel) u64(v uint64) (uint64, error) {
	if !doKernel(v) {
		return 0, fmt.Errorf("ponteiro inválido (%#x)", v)
	}
	var b [8]byte
	err := k.ler(k.pgd, v, b[:])
	return binary.LittleEndian.Uint64(b[:]), err
}

func (k *Kernel) u32(v uint64) (uint32, error) {
	if !doKernel(v) {
		return 0, fmt.Errorf("ponteiro inválido (%#x)", v)
	}
	var b [4]byte
	err := k.ler(k.pgd, v, b[:])
	return binary.LittleEndian.Uint32(b[:]), err
}

func (k *Kernel) textoEm(v uint64, max int) string {
	if !doKernel(v) {
		return ""
	}
	b := make([]byte, max)
	// o texto pode acabar antes do fim da página: lê o que der
	for n := max; n > 0; n /= 2 {
		if k.ler(k.pgd, v, b[:n]) == nil {
			b = b[:n]
			break
		}
		if n == 1 {
			return ""
		}
	}
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return strings.ToValidUTF8(string(b), "?")
}

// desl devolve o deslocamento de um campo, com erro legível se o kernel não o tiver.
func (k *Kernel) desl(estrutura, campo string) (uint64, error) {
	c, err := k.t.Campo(estrutura, campo)
	return c.Deslocamento, err
}

// Processos percorre a lista de processos do kernel (init_task.tasks).
// "comRegioes" pede também as regiões de memória de cada processo.
func (k *Kernel) Processos(comRegioes bool) ([]Processo, error) {
	var d struct{ tasks, pid, tgid, comm, pai, mm, cred, flags, saida, inicio, uid uint64 }
	var err error
	campo := func(dst *uint64, estrutura, nome string) {
		if err == nil {
			*dst, err = k.desl(estrutura, nome)
		}
	}
	campo(&d.tasks, "task_struct", "tasks")
	campo(&d.pid, "task_struct", "pid")
	campo(&d.tgid, "task_struct", "tgid")
	campo(&d.comm, "task_struct", "comm")
	campo(&d.pai, "task_struct", "real_parent")
	campo(&d.mm, "task_struct", "mm")
	campo(&d.cred, "task_struct", "cred")
	campo(&d.flags, "task_struct", "flags")
	campo(&d.saida, "task_struct", "exit_state")
	campo(&d.uid, "cred", "uid")
	if err != nil {
		return nil, err
	}
	temInicio := false
	for _, n := range []string{"start_boottime", "real_start_time", "start_time"} {
		if o, e := k.desl("task_struct", n); e == nil {
			d.inicio, temInicio = o, true
			break
		}
	}
	cabeca := k.s["init_task"] + d.tasks
	var ps []Processo
	visto := map[uint64]bool{cabeca: true}
	cur, err := k.u64(cabeca)
	if err != nil {
		return nil, fmt.Errorf("lista de processos: %w", err)
	}
	for cur != cabeca {
		if visto[cur] || len(ps) >= maxProcessos {
			return ps, errors.New("lista de processos em laço ou grande demais: imagem inconsistente")
		}
		visto[cur] = true
		t := cur - d.tasks
		p := Processo{tarefa: t}
		pid, e1 := k.u32(t + d.tgid)
		flags, _ := k.u32(t + d.flags)
		saida, _ := k.u32(t + d.saida)
		if e1 != nil {
			return ps, fmt.Errorf("lista de processos interrompida depois de %d: %w", len(ps), e1)
		}
		p.PID, p.Nome = int(int32(pid)), k.textoEm(t+d.comm, 16)
		p.DoKernel, p.Encerrando = flags&pfKthread != 0, saida != 0
		if pai, err := k.u64(t + d.pai); err == nil && doKernel(pai) {
			if v, err := k.u32(pai + d.tgid); err == nil {
				p.PPID = int(int32(v))
			}
		}
		if cred, err := k.u64(t + d.cred); err == nil && doKernel(cred) {
			p.UID, _ = k.u32(cred + d.uid)
		}
		if temInicio {
			p.InicioNs, _ = k.u64(t + d.inicio)
		}
		if mm, err := k.u64(t + d.mm); err == nil && doKernel(mm) && !p.DoKernel {
			k.memoriaDoProcesso(&p, mm, comRegioes)
		}
		ps = append(ps, p)
		if cur, err = k.u64(cur); err != nil { // list_head.next é o primeiro campo
			return ps, fmt.Errorf("lista de processos interrompida depois de %d: %w", len(ps), err)
		}
	}
	return ps, nil
}

// memoriaDoProcesso preenche executável, linha de comando e regiões.
func (k *Kernel) memoriaDoProcesso(p *Processo, mm uint64, comRegioes bool) {
	aviso := func(f string, a ...any) { p.Avisos = append(p.Avisos, fmt.Sprintf(f, a...)) }
	if o, err := k.desl("mm_struct", "exe_file"); err == nil {
		if arq, err := k.u64(mm + o); err == nil && doKernel(arq) {
			p.Executavel, p.ExecutavelApagado = k.caminho(arq)
		}
	}
	oPgd, e1 := k.desl("mm_struct", "pgd")
	oIni, e2 := k.desl("mm_struct", "arg_start")
	oFim, e3 := k.desl("mm_struct", "arg_end")
	if e1 == nil && e2 == nil && e3 == nil {
		pgdV, _ := k.u64(mm + oPgd)
		ini, _ := k.u64(mm + oIni)
		fim, _ := k.u64(mm + oFim)
		if pgd, err := k.traduzir(k.pgd, pgdV); err == nil && doKernel(pgdV) {
			p.pgd = pgd
		}
		if pgd := p.pgd; pgd != 0 && fim > ini && !doKernel(fim) {
			b := make([]byte, min(fim-ini, maxLinhaDeComando))
			if k.ler(pgd, ini, b) == nil {
				p.LinhaDeComando = strings.ToValidUTF8(strings.TrimSpace(string(bytes.ReplaceAll(bytes.TrimRight(b, "\x00"), []byte{0}, []byte{' '}))), "?")
			} // página trocada para o disco ou ainda não tocada: fica sem
		}
	}
	if !comRegioes {
		return
	}
	vmas, err := k.areas(mm)
	if err != nil {
		aviso("regiões de memória: %v", err)
	}
	var o struct{ ini, fim, flags, arq, mm uint64 }
	for _, c := range []struct {
		dst  *uint64
		nome string
	}{{&o.ini, "vm_start"}, {&o.fim, "vm_end"}, {&o.flags, "vm_flags"}, {&o.arq, "vm_file"}, {&o.mm, "vm_mm"}} {
		if *c.dst, err = k.desl("vm_area_struct", c.nome); err != nil {
			aviso("regiões de memória: %v", err)
			return
		}
	}
	nomes := map[uint64]Regiao{} // o mesmo arquivo aparece em várias regiões
	for _, v := range vmas {
		ini, e1 := k.u64(v + o.ini)
		fim, e2 := k.u64(v + o.fim)
		dono, e3 := k.u64(v + o.mm)
		flags, e4 := k.u64(v + o.flags)
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || dono != mm || fim <= ini || doKernel(fim) {
			continue // não é uma região deste processo: resto de nó reaproveitado
		}
		r := Regiao{Inicio: ini, Fim: fim, Leitura: flags&1 != 0, Escrita: flags&2 != 0, Execucao: flags&4 != 0, Compartilhada: flags&8 != 0}
		if arq, err := k.u64(v + o.arq); err == nil && doKernel(arq) {
			c, ok := nomes[arq]
			if !ok {
				c.Arquivo, c.ArquivoApagado = k.caminho(arq)
				nomes[arq] = c
			}
			r.Arquivo, r.ArquivoApagado = c.Arquivo, c.ArquivoApagado
			if r.Arquivo == "" {
				r.Arquivo = "(arquivo sem nome legível)"
			}
		}
		p.Regioes = append(p.Regioes, r)
	}
	ordenarRegioes(p.Regioes)
}

func ordenarRegioes(rs []Regiao) {
	for i := 1; i < len(rs); i++ { // quase sempre já vem em ordem
		for j := i; j > 0 && rs[j].Inicio < rs[j-1].Inicio; j-- {
			rs[j], rs[j-1] = rs[j-1], rs[j]
		}
	}
}

// areas devolve os endereços das vm_area_struct de um mm: pela árvore maple
// (kernel 6.1 em diante) ou pela lista encadeada (antes disso).
func (k *Kernel) areas(mm uint64) ([]uint64, error) {
	if oLista, err := k.desl("mm_struct", "mmap"); err == nil {
		oProx, err := k.desl("vm_area_struct", "vm_next")
		if err != nil {
			return nil, err
		}
		var vs []uint64
		v, err := k.u64(mm + oLista)
		for err == nil && doKernel(v) {
			if len(vs) >= maxRegioes {
				return vs, errors.New("regiões demais")
			}
			vs = append(vs, v)
			v, err = k.u64(v + oProx)
		}
		return vs, nil
	}
	oArv, err := k.desl("mm_struct", "mm_mt")
	if err != nil {
		return nil, err
	}
	oRaiz, err := k.desl("maple_tree", "ma_root")
	if err != nil {
		return nil, err
	}
	fAlcance, e1 := k.t.Campo("maple_range_64", "slot")
	fAloc, e2 := k.t.Campo("maple_arange_64", "slot")
	fDenso, e3 := k.t.Campo("maple_node", "slot")
	pAlcance, e4 := k.t.Campo("maple_range_64", "pivot")
	pAloc, e5 := k.t.Campo("maple_arange_64", "pivot")
	for _, e := range []error{e1, e2, e3, e4, e5} {
		if e != nil {
			return nil, e
		}
	}
	raiz, err := k.u64(mm + oArv + oRaiz)
	if err != nil {
		return nil, err
	}
	var vs []uint64
	nos := 0
	ehNo := func(e uint64) bool { return e&3 == 2 && e > 4096 }
	var descer func(e uint64, nivel int) error
	descer = func(e uint64, nivel int) error {
		if nos++; nos > maxNosArvore || nivel > maxProfundidade {
			return errors.New("árvore de regiões grande demais ou em laço")
		}
		no, tipo := e&^0xff, (e>>3)&0xf
		if !doKernel(no) {
			return nil
		}
		// tipos: 0 denso e 1 folha guardam as regiões; 2 alcance e 3 alcance com
		// vãos são nós internos, e os filhos vêm como ponteiro com o tipo nos
		// bits de baixo (só a raiz leva a marca de nó do xarray).
		slots, pivos := fAlcance, pAlcance
		switch tipo {
		case 0:
			slots, pivos = fDenso, Campo{}
		case 3:
			slots, pivos = fAloc, pAloc
		case 1, 2:
		default:
			return nil
		}
		bruto := make([]byte, (slots.Deslocamento+uint64(slots.Elementos)*8+7)&^7)
		if len(bruto) > 1024 || k.ler(k.pgd, no, bruto) != nil {
			return nil
		}
		le := func(o uint64) uint64 { return binary.LittleEndian.Uint64(bruto[o:]) }
		for i := uint32(0); i < slots.Elementos; i++ {
			// depois do último intervalo os pivôs ficam zerados
			if i > 0 && pivos.Elementos > 0 && i-1 < pivos.Elementos && le(pivos.Deslocamento+uint64(i-1)*8) == 0 {
				break
			}
			s := le(slots.Deslocamento + uint64(i)*8)
			switch {
			case s == 0:
			case tipo <= 1:
				// folha: o conteúdo é a região. O último espaço de um nó que não
				// está cheio guarda metadados: o filtro de ponteiro o descarta.
				if doKernel(s) && s&7 == 0 {
					if len(vs) >= maxRegioes {
						return errors.New("regiões demais")
					}
					vs = append(vs, s)
				}
			default:
				if err := descer(s, nivel+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	switch {
	case raiz == 0:
		return nil, nil
	case ehNo(raiz):
		err = descer(raiz, 0)
	case doKernel(raiz):
		vs = append(vs, raiz) // uma região só, guardada direto na raiz
	}
	return vs, err
}

// caminho monta o caminho de um struct file, subindo pelos diretórios e
// atravessando os pontos de montagem. O segundo valor diz se o arquivo foi
// apagado (não tem mais nome no disco).
func (k *Kernel) caminho(arq uint64) (string, bool) {
	oDentry, e1 := k.desl("file", "f_path.dentry")
	oMnt, e2 := k.desl("file", "f_path.mnt")
	oNome, e3 := k.desl("dentry", "d_name.name")
	oPai, e4 := k.desl("dentry", "d_parent")
	oInode, e5 := k.desl("dentry", "d_inode")
	oLinks, e6 := k.desl("inode", "i_nlink")
	for _, e := range []error{e1, e2, e3, e4, e5, e6} {
		if e != nil {
			return "", false
		}
	}
	d, err := k.u64(arq + oDentry)
	if err != nil || !doKernel(d) {
		return "", false
	}
	apagado := false
	if ino, err := k.u64(d + oInode); err == nil && doKernel(ino) {
		if n, err := k.u32(ino + oLinks); err == nil && n == 0 {
			apagado = true
		}
	}
	mnt, _ := k.u64(arq + oMnt)
	oRaizMnt, m1 := k.desl("vfsmount", "mnt_root")
	oNoMount, m2 := k.desl("mount", "mnt")
	oMntPai, m3 := k.desl("mount", "mnt_parent")
	oPonto, m4 := k.desl("mount", "mnt_mountpoint")
	montagens := m1 == nil && m2 == nil && m3 == nil && m4 == nil && doKernel(mnt)
	var partes []string
	for i := 0; i < maxComponentes; i++ {
		pai, err := k.u64(d + oPai)
		if err != nil {
			break
		}
		raizDoSistema := pai == d
		if montagens {
			if r, err := k.u64(mnt + oRaizMnt); err == nil && r == d {
				raizDoSistema = true
			}
		}
		if raizDoSistema {
			if !montagens {
				break
			}
			m := mnt - oNoMount
			mPai, e1 := k.u64(m + oMntPai)
			ponto, e2 := k.u64(m + oPonto)
			if e1 != nil || e2 != nil || mPai == m || !doKernel(mPai) || !doKernel(ponto) {
				break // chegou à raiz de tudo
			}
			d, mnt = ponto, mPai+oNoMount
			continue
		}
		pNome, err := k.u64(d + oNome)
		if err != nil {
			break
		}
		if n := k.textoEm(pNome, 256); n != "" {
			partes = append(partes, n)
		}
		d = pai
	}
	if len(partes) == 0 {
		return "", apagado
	}
	for i, j := 0, len(partes)-1; i < j; i, j = i+1, j-1 {
		partes[i], partes[j] = partes[j], partes[i]
	}
	return "/" + strings.Join(partes, "/"), apagado
}

// LerRegiao copia o conteúdo de uma região de memória de um processo, até
// "max" bytes. Página que não está na memória (nunca tocada ou trocada para o
// disco) vem zerada; o segundo valor é quantas páginas foram lidas de fato.
func (k *Kernel) LerRegiao(p Processo, r Regiao, max uint64) ([]byte, int) {
	if p.pgd == 0 || r.Fim <= r.Inicio || doKernel(r.Fim) {
		return nil, 0
	}
	n := min(r.Fim-r.Inicio, max)
	b := make([]byte, n)
	lidas := 0
	for o := uint64(0); o < n; o += TamPagina {
		fim := min(o+TamPagina, n)
		if k.ler(p.pgd, r.Inicio+o, b[o:fim]) == nil {
			lidas++
		}
	}
	return b, lidas
}
