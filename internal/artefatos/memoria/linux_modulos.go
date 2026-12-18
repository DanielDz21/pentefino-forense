package memoria

import (
	"errors"
	"fmt"
	"sort"
)

const (
	maxModulos       = 8192
	taintForaDaArvor = 1 << 12 // TAINT_OOT_MODULE
	taintSemAssinat  = 1 << 13 // TAINT_UNSIGNED_MODULE
	taintForcado     = 1 << 1  // TAINT_FORCED_MODULE
)

// Modulo é um módulo do kernel achado na memória.
type Modulo struct {
	Nome         string
	Base         uint64 // endereço do código
	Tamanho      uint64 // soma das áreas do módulo
	Estado       string // "ativo", "carregando", "saindo", "formado"
	ForaDaArvore bool   // não veio com o kernel
	SemAssinatura,
	Forcado bool
	NaLista bool // está na lista que o /proc/modules e o lsmod mostram
	NoSysfs bool // tem entrada em /sys/module
	// ListaInteira: a lista de módulos foi lida até o fim, sem registro
	// ilegível. Sem isso, estar fora da lista não quer dizer nada.
	ListaInteira bool
}

// Escondido diz se o módulo está carregado mas fora da lista: é o que um
// rootkit faz para não aparecer no lsmod.
func (m Modulo) Escondido() bool { return !m.NaLista && m.ListaInteira }

// Modulos lê os módulos do kernel por dois caminhos: a lista "modules" (a que
// o /proc/modules mostra) e os objetos de /sys/module (module_kset). Quem
// aparece só no segundo se tirou da lista. Um módulo que apague os dois
// rastros não é achado por aqui.
func (k *Kernel) Modulos() ([]Modulo, error) {
	oLista, e1 := k.desl("module", "list")
	oNome, e2 := k.desl("module", "name")
	for _, e := range []error{e1, e2} {
		if e != nil {
			return nil, e
		}
	}
	cabeca, ok := k.s["modules"]
	if !ok {
		return nil, errors.New("o kallsyms não tem o símbolo modules")
	}
	porEnd := map[uint64]*Modulo{}
	var ordem []uint64
	achar := func(mod uint64) *Modulo {
		if m := porEnd[mod]; m != nil {
			return m
		}
		m := k.modulo(mod, oNome)
		if m == nil {
			return nil
		}
		porEnd[mod] = m
		ordem = append(ordem, mod)
		return m
	}
	var erro, motivo error
	ilegiveis := 0
	visto := map[uint64]bool{cabeca: true}
	cur, err := k.u64(cabeca)
	if err != nil {
		return nil, fmt.Errorf("lista de módulos: %w", err)
	}
	for cur != cabeca {
		if visto[cur] || len(visto) > maxModulos {
			erro = errors.New("lista de módulos em laço ou grande demais: imagem inconsistente")
			break
		}
		visto[cur] = true
		if m := achar(cur - oLista); m != nil {
			m.NaLista = true
		} else {
			ilegiveis++
			if motivo == nil {
				var b [1]byte
				if motivo = k.ler(k.pgd, cur-oLista+oNome, b[:]); motivo == nil {
					motivo = errors.New("o nome não é texto")
				}
			}
		}
		if cur, err = k.u64(cur); err != nil {
			erro = fmt.Errorf("lista de módulos interrompida depois de %d: %w", len(ordem), err)
			break
		}
	}
	if erro == nil && ilegiveis > 0 {
		erro = fmt.Errorf("%d registro(s) da lista de módulos não puderam ser lidos da imagem (o primeiro: %w)", ilegiveis, motivo)
	}
	listaInteira := erro == nil
	// Segundo caminho: /sys/module. Entradas de código embutido no kernel não
	// têm módulo por trás (mod nulo) e ficam de fora.
	if e := k.modulosDoSysfs(func(mod uint64) {
		if m := achar(mod); m != nil {
			m.NoSysfs = true
		}
	}); e != nil && erro == nil {
		erro = e
	}
	ms := make([]Modulo, 0, len(ordem))
	for _, e := range ordem {
		porEnd[e].ListaInteira = listaInteira
		ms = append(ms, *porEnd[e])
	}
	sort.SliceStable(ms, func(i, j int) bool { return ms[i].Nome < ms[j].Nome })
	return ms, erro
}

// modulo lê um struct module. Devolve nil se o que está no endereço não tem
// cara de módulo (nome vazio ou com byte estranho).
func (k *Kernel) modulo(mod, oNome uint64) *Modulo {
	nome := k.textoEm(mod+oNome, 56)
	if nome == "" {
		return nil
	}
	for _, c := range []byte(nome) {
		if c < 0x21 || c > 0x7e {
			return nil
		}
	}
	m := &Modulo{Nome: nome}
	if o, err := k.desl("module", "state"); err == nil {
		v, _ := k.u32(mod + o)
		m.Estado = map[uint32]string{0: "ativo", 1: "carregando", 2: "saindo", 3: "formado"}[v]
	}
	if o, err := k.desl("module", "taints"); err == nil {
		v, _ := k.u64(mod + o)
		m.ForaDaArvore, m.SemAssinatura, m.Forcado = v&taintForaDaArvor != 0, v&taintSemAssinat != 0, v&taintForcado != 0
	}
	// A partir do 6.4 o módulo tem um vetor de áreas (mem[]); antes, core_layout.
	if c, err := k.t.Campo("module", "mem"); err == nil && c.Elementos > 0 {
		tam := c.Tamanho / uint64(c.Elementos)
		oBase, e1 := k.desl("module_memory", "base")
		oTam, e2 := k.desl("module_memory", "size")
		if e1 == nil && e2 == nil && tam > 0 {
			for i := uint64(0); i < uint64(c.Elementos) && i < 16; i++ {
				base, _ := k.u64(mod + c.Deslocamento + i*tam + oBase)
				n, _ := k.u32(mod + c.Deslocamento + i*tam + oTam)
				if i == 0 {
					m.Base = base
				}
				m.Tamanho += uint64(n)
			}
		}
	} else if oBase, err := k.desl("module", "core_layout.base"); err == nil {
		m.Base, _ = k.u64(mod + oBase)
		if oTam, err := k.desl("module", "core_layout.size"); err == nil {
			n, _ := k.u32(mod + oTam)
			m.Tamanho = uint64(n)
		}
	}
	return m
}

// modulosDoSysfs percorre os objetos de module_kset e chama f para cada
// módulo de verdade.
func (k *Kernel) modulosDoSysfs(f func(mod uint64)) error {
	pKset, ok := k.s["module_kset"]
	if !ok {
		return nil // sem o símbolo, fica só a lista
	}
	oLista, e1 := k.desl("kset", "list")
	oEntrada, e2 := k.desl("kobject", "entry")
	oKobj, e3 := k.desl("module_kobject", "kobj")
	oMod, e4 := k.desl("module_kobject", "mod")
	for _, e := range []error{e1, e2, e3, e4} {
		if e != nil {
			return nil
		}
	}
	kset, err := k.u64(pKset)
	if err != nil || !doKernel(kset) {
		return nil
	}
	cabeca := kset + oLista
	visto := map[uint64]bool{cabeca: true}
	cur, err := k.u64(cabeca)
	if err != nil {
		return fmt.Errorf("objetos de /sys/module: %w", err)
	}
	for cur != cabeca {
		if visto[cur] || len(visto) > maxModulos {
			return errors.New("objetos de /sys/module em laço ou grandes demais: imagem inconsistente")
		}
		visto[cur] = true
		mk := cur - oEntrada - oKobj
		if mod, err := k.u64(mk + oMod); err == nil && doKernel(mod) {
			f(mod)
		}
		if cur, err = k.u64(cur); err != nil {
			return fmt.Errorf("objetos de /sys/module interrompidos: %w", err)
		}
	}
	return nil
}
