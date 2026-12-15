// Package ese lê bancos no formato ESE (Extensible Storage Engine, também
// chamado JET Blue), usado pelo Windows no SRUM (SRUDB.dat), na busca, no
// Active Directory e em outros componentes. É só leitura e lê o arquivo como
// ele está: não aplica os logs de transação que ficam ao lado.
//
// O que está implementado: cabeçalho, páginas de 4, 8, 16 e 32 KiB no formato
// do Windows 7 em diante, árvores B+, catálogo (MSysObjects), colunas fixas,
// variáveis e marcadas, valores longos guardados à parte e a compactação de 7
// bits. Valores compactados com LZXPRESS e colunas com vários valores são
// entregues como estão, com a indicação em Valor.
package ese

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"time"
	"unicode/utf16"
)

// Limites para entrada malformada.
const (
	maxProfundidade  = 32        // níveis de uma árvore B+
	maxValorLongo    = 16 << 20  // bytes de um valor longo
	maxTotalLongos   = 256 << 20 // bytes de todos os valores longos de uma tabela
	maxColunas       = 4096      // colunas por tabela
	maxObjetos       = 1 << 20   // linhas do catálogo
	assinaturaESE    = 0x89ABCDEF
	paginaDoCatalogo = 4
)

// Tipos de coluna (JET_coltyp).
const (
	TipoBit          = 1
	TipoByte         = 2
	TipoCurto        = 3
	TipoLongo        = 4
	TipoMoeda        = 5
	TipoReal32       = 6
	TipoReal64       = 7
	TipoData         = 8
	TipoBinario      = 9
	TipoTexto        = 10
	TipoBinarioLongo = 11
	TipoTextoLongo   = 12
	TipoLongoSemSin  = 14
	TipoLongoLongo   = 15
	TipoGUID         = 16
	TipoCurtoSemSin  = 17
)

// flags de página
const (
	pagRaiz     = 0x1
	pagFolha    = 0x2
	pagEspaco   = 0x20
	pagIndice   = 0x40
	pagLongo    = 0x80
	tagApagado  = 0x2
	tagChaveCom = 0x4
)

// flags de valor marcado
const (
	marcadoCompactado = 0x2
	marcadoSeparado   = 0x4
	marcadoMultiplo   = 0x8
)

// Coluna descreve uma coluna de uma tabela.
type Coluna struct {
	ID           uint32
	Nome         string
	Tipo         int
	Tamanho      int
	deslocamento int // posição no registro, para as fixas
}

// Tabela é uma tabela do banco.
type Tabela struct {
	Nome    string
	Colunas []Coluna
	b       *Banco
	raiz    uint32
	raizLV  uint32
	porNome map[string]int
	longos  map[uint32][]byte
}

// Banco é um arquivo ESE aberto.
type Banco struct {
	r         io.ReaderAt
	tamPagina int
	paginas   uint32 // páginas de dados (sem as duas de cabeçalho)
	cab       int    // tamanho do cabeçalho de página
	tabelas   map[string]*Tabela
	ordem     []string
	// Sujo é verdadeiro quando o banco não foi fechado de forma limpa: há
	// alterações nos logs de transação que não estão no arquivo.
	Sujo bool
}

// Abrir lê o cabeçalho e o catálogo.
func Abrir(r io.ReaderAt, tam int64) (*Banco, error) {
	cab := make([]byte, 668)
	if _, err := r.ReadAt(cab, 0); err != nil {
		return nil, errors.New("ESE: arquivo curto demais")
	}
	le := binary.LittleEndian
	if le.Uint32(cab[4:]) != assinaturaESE {
		return nil, errors.New("ESE: assinatura ausente")
	}
	if tipo := le.Uint32(cab[12:]); tipo != 0 {
		return nil, errors.New("ESE: o arquivo não é um banco de dados (é um arquivo de streaming)")
	}
	tp := int(le.Uint32(cab[236:]))
	if tp == 0 {
		tp = 4096
	}
	if tp != 4096 && tp != 8192 && tp != 16384 && tp != 32768 {
		return nil, fmt.Errorf("ESE: tamanho de página não suportado (%d)", tp)
	}
	if versao, revisao := le.Uint32(cab[8:]), le.Uint32(cab[232:]); versao != 0x620 || revisao < 0x11 {
		return nil, fmt.Errorf("ESE: formato anterior ao Windows 7 não suportado (versão %#x, revisão %#x)", versao, revisao)
	}
	if tam < int64(3*tp) {
		return nil, errors.New("ESE: arquivo sem páginas de dados")
	}
	b := &Banco{r: r, tamPagina: tp, paginas: uint32(min(tam/int64(tp)-2, math.MaxUint32)), cab: 40, tabelas: map[string]*Tabela{}}
	if tp > 8192 {
		b.cab = 80
	}
	b.Sujo = le.Uint32(cab[52:]) == 2
	if err := b.lerCatalogo(); err != nil {
		return nil, err
	}
	return b, nil
}

// TamanhoPagina devolve o tamanho da página do banco.
func (b *Banco) TamanhoPagina() int { return b.tamPagina }

// Tabelas devolve os nomes das tabelas, na ordem do catálogo.
func (b *Banco) Tabelas() []string { return append([]string(nil), b.ordem...) }

// Tabela devolve a tabela com o nome dado.
func (b *Banco) Tabela(nome string) (*Tabela, bool) {
	t, ok := b.tabelas[nome]
	return t, ok
}

type pagina struct {
	dados []byte
	flags uint32
	tags  int
	cab   int
	longa bool // páginas de 16 e 32 KiB guardam as flags do tag dentro do valor
}

func (b *Banco) pagina(n uint32) (*pagina, error) {
	if n == 0 || n > b.paginas {
		return nil, fmt.Errorf("ESE: página %d fora do arquivo", n)
	}
	d := make([]byte, b.tamPagina)
	if _, err := b.r.ReadAt(d, int64(n+1)*int64(b.tamPagina)); err != nil {
		return nil, fmt.Errorf("ESE: página %d ilegível", n)
	}
	le := binary.LittleEndian
	p := &pagina{dados: d, flags: le.Uint32(d[36:]), tags: int(le.Uint16(d[34:])), cab: b.cab, longa: b.tamPagina > 8192}
	if b.tamPagina <= 8192 {
		// Em página de 4 e 8 KiB o contador de tags só usa os 12 bits de baixo; os de
		// cima são marcas. O SRUDB.dat do Windows 11 24H2 (páginas de 4 KiB) traz a
		// marca 0x1000 ligada, e sem o corte a página era recusada.
		p.tags &= 0x0FFF
	}
	if p.tags > (b.tamPagina-b.cab)/4 {
		return nil, fmt.Errorf("ESE: página %d com número de tags inválido", n)
	}
	return p, nil
}

// tag devolve o valor e as flags do tag i.
func (p *pagina) tag(i int) ([]byte, byte, bool) {
	if i < 0 || i >= p.tags {
		return nil, 0, false
	}
	pos := len(p.dados) - 4*(i+1)
	le := binary.LittleEndian
	tam, off := le.Uint16(p.dados[pos:]), le.Uint16(p.dados[pos+2:])
	var flags byte
	var t, o int
	if p.longa {
		t, o = int(tam&0x7FFF), int(off&0x7FFF)
	} else {
		t, o, flags = int(tam&0x1FFF), int(off&0x1FFF), byte(off>>13)
	}
	ini := p.cab + o
	if ini+t > len(p.dados)-4*p.tags || ini < p.cab {
		return nil, 0, false
	}
	v := p.dados[ini : ini+t]
	if p.longa && i > 0 && t >= 2 {
		flags = v[1] >> 5
	}
	return v, flags, true
}

// entrada separa a chave e o conteúdo de uma entrada de página (tags 1 em diante).
func (p *pagina) entrada(i int, comum []byte) (chave, conteudo []byte, apagada, ok bool) {
	v, flags, ok := p.tag(i)
	if !ok {
		return nil, nil, false, false
	}
	le := binary.LittleEndian
	pos := 0
	prefixo := 0
	primeiro := true
	ler16 := func() (int, bool) {
		if pos+2 > len(v) {
			return 0, false
		}
		x := le.Uint16(v[pos:])
		if primeiro && p.longa {
			x &= 0x1FFF
		}
		primeiro = false
		pos += 2
		return int(x), true
	}
	if flags&tagChaveCom != 0 {
		if prefixo, ok = ler16(); !ok {
			return nil, nil, false, false
		}
	}
	local, ok := ler16()
	if !ok || pos+local > len(v) {
		return nil, nil, false, false
	}
	if prefixo > len(comum) {
		prefixo = len(comum)
	}
	chave = make([]byte, 0, prefixo+local)
	chave = append(append(chave, comum[:prefixo]...), v[pos:pos+local]...)
	return chave, v[pos+local:], flags&tagApagado != 0, true
}

// percorrer visita as entradas das folhas da árvore que começa em raiz.
func (b *Banco) percorrer(raiz uint32, fn func(chave, conteudo []byte) error) error {
	vistas := map[uint32]bool{}
	var descer func(n uint32, nivel int) error
	descer = func(n uint32, nivel int) error {
		if nivel > maxProfundidade {
			return errors.New("ESE: árvore profunda demais")
		}
		if vistas[n] {
			return errors.New("ESE: árvore com ciclo")
		}
		vistas[n] = true
		p, err := b.pagina(n)
		if err != nil {
			return err
		}
		if p.flags&pagEspaco != 0 {
			return nil
		}
		var comum []byte
		if nivel > 0 || p.flags&pagRaiz == 0 {
			comum, _, _ = p.tag(0)
		}
		for i := 1; i < p.tags; i++ {
			chave, conteudo, apagada, ok := p.entrada(i, comum)
			if !ok {
				continue
			}
			if p.flags&pagFolha != 0 {
				if apagada {
					continue
				}
				if err := fn(chave, conteudo); err != nil {
					return err
				}
				continue
			}
			if len(conteudo) < 4 {
				continue
			}
			if err := descer(binary.LittleEndian.Uint32(conteudo), nivel+1); err != nil {
				return err
			}
		}
		return nil
	}
	return descer(raiz, 0)
}

// colunas do catálogo (MSysObjects), fixas no formato.
var colunasCatalogo = []Coluna{
	{1, "ObjidTable", TipoLongo, 4, 4}, {2, "Type", TipoCurto, 2, 8}, {3, "Id", TipoLongo, 4, 10},
	{4, "ColtypOrPgnoFDP", TipoLongo, 4, 14}, {5, "SpaceUsage", TipoLongo, 4, 18}, {6, "Flags", TipoLongo, 4, 22},
	{7, "PagesOrLocale", TipoLongo, 4, 26}, {8, "RootFlag", TipoBit, 1, 30}, {9, "RecordOffset", TipoCurto, 2, 31},
	{10, "LCMapFlags", TipoLongo, 4, 33}, {11, "KeyMost", TipoCurtoSemSin, 2, 37}, {12, "LVChunkMax", TipoLongo, 4, 39},
	{128, "Name", TipoTexto, 0, 0},
}

func (b *Banco) lerCatalogo() error {
	cat := &Tabela{Nome: "MSysObjects", Colunas: colunasCatalogo, b: b, raiz: paginaDoCatalogo}
	cat.indexar()
	porID := map[int64]*Tabela{}
	n := 0
	err := cat.Percorrer(func(r Registro) error {
		if n++; n > maxObjetos {
			return errors.New("ESE: catálogo grande demais")
		}
		dono, _ := r.Inteiro("ObjidTable")
		tipo, _ := r.Inteiro("Type")
		id, _ := r.Inteiro("Id")
		v, _ := r.Inteiro("ColtypOrPgnoFDP")
		nome, _ := r.Texto("Name")
		switch tipo {
		case 1: // tabela
			t := &Tabela{Nome: nome, b: b, raiz: uint32(v)}
			porID[dono] = t
			if _, repetida := b.tabelas[nome]; !repetida && nome != "" {
				b.tabelas[nome] = t
				b.ordem = append(b.ordem, nome)
			}
		case 2: // coluna
			if t := porID[dono]; t != nil && len(t.Colunas) < maxColunas {
				tam, _ := r.Inteiro("SpaceUsage")
				t.Colunas = append(t.Colunas, Coluna{ID: uint32(id), Nome: nome, Tipo: int(v), Tamanho: int(tam)})
			}
		case 4: // árvore dos valores longos
			if t := porID[dono]; t != nil {
				t.raizLV = uint32(v)
			}
		}
		return nil
	})
	for _, t := range b.tabelas {
		sort.SliceStable(t.Colunas, func(i, j int) bool { return t.Colunas[i].ID < t.Colunas[j].ID })
		// As colunas fixas ficam no registro na ordem do identificador, uma
		// depois da outra, a partir do cabeçalho de 4 bytes.
		pos := 4
		for i := range t.Colunas {
			c := &t.Colunas[i]
			if c.ID > 127 {
				break
			}
			tam := tamanhoFixo(c.Tipo)
			if tam == 0 {
				tam = c.Tamanho
			}
			if tam < 0 || tam > 1<<16 {
				tam = 0
			}
			c.deslocamento = pos
			pos += tam
		}
		t.indexar()
	}
	if len(b.tabelas) == 0 && err == nil {
		err = errors.New("ESE: catálogo sem tabelas")
	}
	return err
}

func (t *Tabela) indexar() {
	t.porNome = make(map[string]int, len(t.Colunas))
	for i, c := range t.Colunas {
		if _, tem := t.porNome[c.Nome]; !tem {
			t.porNome[c.Nome] = i
		}
	}
}

func tamanhoFixo(tipo int) int {
	switch tipo {
	case TipoBit, TipoByte:
		return 1
	case TipoCurto, TipoCurtoSemSin:
		return 2
	case TipoLongo, TipoLongoSemSin, TipoReal32:
		return 4
	case TipoMoeda, TipoReal64, TipoData, TipoLongoLongo:
		return 8
	case TipoGUID:
		return 16
	}
	return 0
}

// Valor é o conteúdo de uma coluna num registro.
type Valor struct {
	Dados []byte
	// Compactado: o valor está em LZXPRESS e não foi expandido.
	Compactado bool
	// Multiplo: a coluna tem vários valores; Dados traz o bloco inteiro.
	Multiplo bool
	// Incompleto: o valor longo não foi encontrado ou passou do limite.
	Incompleto bool
}

// Registro é uma linha de uma tabela.
type Registro struct {
	t       *Tabela
	valores map[uint32]Valor
}

// Percorrer chama fn para cada registro da tabela, na ordem da chave primária.
func (t *Tabela) Percorrer(fn func(Registro) error) error {
	if t.raizLV != 0 && t.longos == nil {
		t.carregarLongos()
	}
	return t.b.percorrer(t.raiz, func(_, d []byte) error {
		r, ok := t.registro(d)
		if !ok {
			return nil
		}
		return fn(r)
	})
}

// carregarLongos lê a árvore dos valores longos da tabela. Erros são
// tolerados: o que faltar aparece como Incompleto no registro.
func (t *Tabela) carregarLongos() {
	t.longos = map[uint32][]byte{}
	total := 0
	_ = t.b.percorrer(t.raizLV, func(chave, d []byte) error {
		if len(chave) != 8 {
			return nil // 4 bytes: cabeçalho do valor (contagem de referências e tamanho)
		}
		id, pos := binary.BigEndian.Uint32(chave), int(binary.BigEndian.Uint32(chave[4:]))
		atual := t.longos[id]
		if pos != len(atual) || len(atual)+len(d) > maxValorLongo || total+len(d) > maxTotalLongos {
			return nil
		}
		total += len(d)
		t.longos[id] = append(atual, d...)
		return nil
	})
}

func (t *Tabela) registro(d []byte) (Registro, bool) {
	if len(d) < 4 {
		return Registro{}, false
	}
	le := binary.LittleEndian
	ultFixa, ultVar, posVar := int(d[0]), int(d[1]), int(le.Uint16(d[2:]))
	if posVar < 4 || posVar > len(d) {
		return Registro{}, false
	}
	r := Registro{t: t, valores: map[uint32]Valor{}}
	// fixas: o mapa de nulos fica logo antes das variáveis, um bit por coluna
	bitmap := (ultFixa + 7) / 8
	if bitmap > posVar-4 {
		return Registro{}, false
	}
	nulos := d[posVar-bitmap : posVar]
	for _, c := range t.Colunas {
		if c.ID > 127 || int(c.ID) > ultFixa {
			continue
		}
		tam := tamanhoFixo(c.Tipo)
		if tam == 0 {
			tam = c.Tamanho // binário ou texto de tamanho fixo
		}
		if nulos[(c.ID-1)/8]&(1<<((c.ID-1)%8)) != 0 || tam <= 0 || c.deslocamento < 4 || c.deslocamento+tam > posVar-bitmap {
			continue
		}
		r.valores[c.ID] = Valor{Dados: d[c.deslocamento : c.deslocamento+tam]}
	}
	// variáveis: uma tabela de fins acumulados, com o bit alto marcando nulo
	nVar := 0
	if ultVar >= 128 {
		nVar = ultVar - 127
	}
	iniDados := posVar + 2*nVar
	if iniDados > len(d) {
		return r, true
	}
	ant := 0
	for i := 0; i < nVar; i++ {
		fim := le.Uint16(d[posVar+2*i:])
		f := int(fim & 0x7FFF)
		if fim&0x8000 == 0 && f >= ant && iniDados+f <= len(d) {
			r.valores[uint32(128+i)] = Valor{Dados: d[iniDados+ant : iniDados+f]}
		}
		if f >= ant {
			ant = f
		}
	}
	// marcadas: tabela de (coluna, posição), depois os valores
	m := d[min(iniDados+ant, len(d)):]
	if len(m) < 4 {
		return r, true
	}
	longa := t.b.tamPagina > 8192
	mascara := uint16(0x3FFF)
	if longa {
		mascara = 0x7FFF
	}
	n := int(le.Uint16(m[2:])&mascara) / 4
	if n == 0 || 4*n > len(m) {
		return r, true
	}
	for i := 0; i < n; i++ {
		id, pos := le.Uint16(m[4*i:]), le.Uint16(m[4*i+2:])
		ini, fim := int(pos&mascara), len(m)
		if i+1 < n {
			fim = int(le.Uint16(m[4*i+6:]) & mascara)
		}
		if ini > fim || fim > len(m) || ini < 4*n {
			continue
		}
		v := m[ini:fim]
		var flags byte
		if (longa || pos&0x4000 != 0) && len(v) > 0 {
			flags, v = v[0], v[1:]
		}
		r.valores[uint32(id)] = t.marcado(v, flags)
	}
	return r, true
}

func (t *Tabela) marcado(v []byte, flags byte) Valor {
	if flags&marcadoMultiplo != 0 {
		return Valor{Dados: v, Multiplo: true}
	}
	if flags&marcadoSeparado != 0 {
		if len(v) < 4 {
			return Valor{Incompleto: true}
		}
		d, ok := t.longos[binary.LittleEndian.Uint32(v)]
		if !ok {
			return Valor{Incompleto: true}
		}
		v = d
	}
	// A compactação é reconhecida pelo primeiro byte, como faz o próprio ESE:
	// vale para o valor guardado no registro e para o guardado à parte.
	if flags&marcadoCompactado != 0 || flags&marcadoSeparado != 0 {
		if d, tipo := expandir(v); tipo == compactado7Bits {
			return Valor{Dados: d}
		} else if tipo == compactadoXpress {
			return Valor{Dados: v, Compactado: true}
		}
	}
	return Valor{Dados: v}
}

const (
	semCompactacao = iota
	compactado7Bits
	compactadoXpress
)

// expandir desfaz a compactação de 7 bits (texto ASCII guardado em 7 bits por
// caractere; a variante "unicode" devolve UTF-16LE).
func expandir(v []byte) ([]byte, int) {
	if len(v) < 2 {
		return v, semCompactacao
	}
	switch v[0] >> 3 {
	case 1, 2:
		bits := (len(v)-1)*8 - int(7-v[0]&7)
		if bits < 0 {
			return v, semCompactacao
		}
		n := bits / 7
		sai := make([]byte, 0, n*2)
		for i := 0; i < n; i++ {
			b := i * 7
			x := uint16(v[1+b/8]) >> (b % 8)
			if b%8 > 1 && 1+b/8+1 < len(v) {
				x |= uint16(v[1+b/8+1]) << (8 - b%8)
			}
			c := byte(x & 0x7F)
			sai = append(sai, c)
			if v[0]>>3 == 2 {
				sai = append(sai, 0)
			}
		}
		return sai, compactado7Bits
	case 3:
		return v, compactadoXpress
	}
	return v, semCompactacao
}

func (r Registro) coluna(nome string) (Coluna, Valor, bool) {
	i, ok := r.t.porNome[nome]
	if !ok {
		return Coluna{}, Valor{}, false
	}
	c := r.t.Colunas[i]
	v, ok := r.valores[c.ID]
	return c, v, ok
}

// Valor devolve o conteúdo bruto da coluna. ok é falso se a coluna não existe
// na tabela ou está nula no registro.
func (r Registro) Valor(nome string) (Valor, bool) {
	_, v, ok := r.coluna(nome)
	return v, ok
}

// Bytes devolve o conteúdo da coluna.
func (r Registro) Bytes(nome string) ([]byte, bool) {
	_, v, ok := r.coluna(nome)
	return v.Dados, ok && !v.Incompleto
}

// Inteiro devolve o valor de uma coluna numérica (ou bit).
func (r Registro) Inteiro(nome string) (int64, bool) {
	c, v, ok := r.coluna(nome)
	if !ok {
		return 0, false
	}
	le, d := binary.LittleEndian, v.Dados
	switch {
	case (c.Tipo == TipoBit || c.Tipo == TipoByte) && len(d) >= 1:
		return int64(d[0]), true
	case c.Tipo == TipoCurto && len(d) >= 2:
		return int64(int16(le.Uint16(d))), true
	case c.Tipo == TipoCurtoSemSin && len(d) >= 2:
		return int64(le.Uint16(d)), true
	case c.Tipo == TipoLongo && len(d) >= 4:
		return int64(int32(le.Uint32(d))), true
	case c.Tipo == TipoLongoSemSin && len(d) >= 4:
		return int64(le.Uint32(d)), true
	case (c.Tipo == TipoLongoLongo || c.Tipo == TipoMoeda) && len(d) >= 8:
		return int64(le.Uint64(d)), true
	}
	return 0, false
}

// Texto devolve o valor de uma coluna de texto. As colunas de texto do ESE
// são ASCII (página de código 1252) ou UTF-16LE (1200); sem a página de
// código à mão, o texto é tratado como UTF-16 quando tem tamanho par e bytes
// altos zerados.
func (r Registro) Texto(nome string) (string, bool) {
	_, v, ok := r.coluna(nome)
	if !ok || v.Incompleto || v.Compactado {
		return "", false
	}
	return TextoDe(v.Dados), true
}

// TextoDe converte bytes de texto do ESE (ASCII ou UTF-16LE) em string.
func TextoDe(d []byte) string {
	if len(d) >= 2 && len(d)%2 == 0 {
		zeros := 0
		for i := 1; i < len(d); i += 2 {
			if d[i] == 0 {
				zeros++
			}
		}
		if zeros*2 >= len(d)/2 {
			u := make([]uint16, 0, len(d)/2)
			for i := 0; i+1 < len(d); i += 2 {
				x := binary.LittleEndian.Uint16(d[i:])
				if x == 0 {
					break
				}
				u = append(u, x)
			}
			return string(utf16.Decode(u))
		}
	}
	s := make([]rune, 0, len(d))
	for _, c := range d {
		if c == 0 {
			break
		}
		s = append(s, rune(c))
	}
	return string(s)
}

// Data devolve o valor de uma coluna de data. O ESE guarda a data como
// número de dias desde 30/12/1899 (data de automação OLE), em ponto flutuante;
// alguns bancos guardam um FILETIME na mesma coluna, reconhecido pela faixa.
func (r Registro) Data(nome string) (time.Time, bool) {
	c, v, ok := r.coluna(nome)
	if !ok || len(v.Dados) < 8 || (c.Tipo != TipoData && c.Tipo != TipoLongoLongo && c.Tipo != TipoMoeda) {
		return time.Time{}, false
	}
	bruto := binary.LittleEndian.Uint64(v.Dados)
	if dias := math.Float64frombits(bruto); dias > 1 && dias < 200000 { // de 1900 a 2447
		seg := dias * 86400
		return time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC).Add(time.Duration(math.Round(seg*1000)) * time.Millisecond), true
	}
	const epoca = 116444736000000000
	if bruto > epoca && bruto < 1<<62 {
		x := bruto - epoca
		return time.Unix(int64(x/10000000), int64(x%10000000)*100).UTC(), true
	}
	return time.Time{}, false
}
