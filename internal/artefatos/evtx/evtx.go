// Package evtx lê arquivos de log de eventos do Windows (.evtx) sem depender
// da API do Windows: interpreta o XML binário (BinXML) de cada registro,
// inclusive modelos (templates) e substituições, e devolve os eventos com os
// campos de System e de EventData/UserData.
//
// Registros ou chunks corrompidos são pulados e contados, sem interromper a
// leitura do restante do arquivo, como é comum em logs de máquinas
// desligadas à força ("dirty").
package evtx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	tamCabecalho = 4096
	tamChunk     = 65536
)

// Evento é um registro de log já interpretado.
type Evento struct {
	RegistroID uint64            `json:"registro"`
	Horario    time.Time         `json:"horario_utc"`
	Canal      string            `json:"canal"`
	Computador string            `json:"computador"`
	Provedor   string            `json:"provedor"`
	EventID    int               `json:"event_id"`
	Nivel      int               `json:"nivel"`
	UsuarioSID string            `json:"usuario_sid,omitempty"`
	ProcessoID int               `json:"processo_id,omitempty"`
	Dados      map[string]string `json:"dados"`
}

// Elemento é um nó do XML do evento depois de aplicar as substituições.
type Elemento struct {
	Nome    string
	Attrs   map[string]string
	Filhos  []*Elemento
	Texto   string
	ordemAt []string
}

// Estatisticas da leitura de um arquivo.
type Estatisticas struct {
	Chunks           int
	ChunksInvalidos  int
	Registros        int
	RegistrosComErro int
}

// Ler interpreta o arquivo inteiro e chama fn para cada evento, na ordem do
// arquivo. Se fn devolver erro, a leitura para e o erro é devolvido.
func Ler(r io.ReaderAt, tamanho int64, fn func(Evento) error) (Estatisticas, error) {
	var st Estatisticas
	cab := make([]byte, 8)
	if _, err := r.ReadAt(cab, 0); err != nil {
		return st, fmt.Errorf("lendo cabeçalho: %w", err)
	}
	if string(cab) != "ElfFile\x00" {
		return st, errors.New("não é um arquivo EVTX (assinatura ElfFile ausente)")
	}
	buf := make([]byte, tamChunk)
	for off := int64(tamCabecalho); off+tamChunk <= tamanho; off += tamChunk {
		if _, err := r.ReadAt(buf, off); err != nil {
			return st, fmt.Errorf("lendo chunk em %d: %w", off, err)
		}
		if string(buf[:8]) != "ElfChnk\x00" {
			if bytes.Count(buf[:512], []byte{0}) == 512 {
				continue // chunk ainda não usado
			}
			st.ChunksInvalidos++
			continue
		}
		st.Chunks++
		c := &chunk{b: buf, modelos: map[uint32]*modelo{}}
		if err := c.registros(&st, fn); err != nil {
			return st, err
		}
	}
	return st, nil
}

// LerArquivo abre e interpreta um arquivo .evtx.
func LerArquivo(caminho string, fn func(Evento) error) (Estatisticas, error) {
	f, err := os.Open(caminho)
	if err != nil {
		return Estatisticas{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return Estatisticas{}, err
	}
	return Ler(f, st.Size(), fn)
}

type chunk struct {
	b       []byte
	modelos map[uint32]*modelo
	prof    int // profundidade de aninhamento, contra recursão infinita em dado malicioso
}

const profMaxima = 64

func (c *chunk) registros(st *Estatisticas, fn func(Evento) error) error {
	livre := int(binary.LittleEndian.Uint32(c.b[0x30:]))
	if livre > len(c.b) || livre < 0x200 {
		livre = len(c.b)
	}
	for off := 0x200; off+24 <= livre; {
		if binary.LittleEndian.Uint32(c.b[off:]) != 0x00002a2a {
			break
		}
		tam := int(binary.LittleEndian.Uint32(c.b[off+4:]))
		if tam < 28 || off+tam > len(c.b) {
			st.RegistrosComErro++
			break
		}
		st.Registros++
		ev, err := c.evento(off, tam)
		if err != nil {
			st.RegistrosComErro++
		} else if err := fn(ev); err != nil {
			return err
		}
		off += tam
	}
	return nil
}

func (c *chunk) evento(off, tam int) (ev Evento, err error) {
	defer func() {
		if r := recover(); r != nil { // índice fora do limite em dado corrompido
			err = fmt.Errorf("registro corrompido: %v", r)
		}
	}()
	id := binary.LittleEndian.Uint64(c.b[off+8:])
	ts := filetime(binary.LittleEndian.Uint64(c.b[off+16:]))
	c.prof = 0
	p := &leitor{c: c, pos: off + 24, fim: off + tam - 4}
	raiz, err := p.fragmento()
	if err != nil {
		return ev, err
	}
	ev = extrair(raiz)
	ev.RegistroID = id
	if ev.Horario.IsZero() {
		ev.Horario = ts
	}
	return ev, nil
}

// ---- modelos e árvore ----

// parte é um pedaço de conteúdo: texto fixo, substituição ou elemento filho.
type parte struct {
	texto    string
	sub      int // índice da substituição, -1 se não for
	opcional bool
	elem     *noh
}

type atributo struct {
	nome  string
	valor []parte
}

type noh struct {
	nome   string
	attrs  []atributo
	partes []parte
	pronto *Elemento // instância de modelo já resolvida (0x0C aninhado)
}

type modelo struct {
	raiz []parte
}

type valor struct {
	tipo byte
	b    []byte
	off  int // posição no chunk (para BinXML embutido)
}

type leitor struct {
	c   *chunk
	pos int
	fim int
}

func (p *leitor) u8() byte {
	v := p.c.b[p.pos]
	p.pos++
	return v
}
func (p *leitor) u16() uint16 {
	v := binary.LittleEndian.Uint16(p.c.b[p.pos:])
	p.pos += 2
	return v
}
func (p *leitor) u32() uint32 {
	v := binary.LittleEndian.Uint32(p.c.b[p.pos:])
	p.pos += 4
	return v
}

// nome lê uma referência a nome; se o nome está definido logo em seguida
// (inline), pula a definição.
func (p *leitor) nome() string {
	off := int(p.u32())
	n := p.c.nomeEm(off)
	if off == p.pos {
		qtd := int(binary.LittleEndian.Uint16(p.c.b[off+6:]))
		p.pos += 8 + 2*qtd + 2
	}
	return n
}

func (c *chunk) nomeEm(off int) string {
	if off+8 > len(c.b) {
		return ""
	}
	qtd := int(binary.LittleEndian.Uint16(c.b[off+6:]))
	if off+8+2*qtd > len(c.b) {
		return ""
	}
	return utf16s(c.b[off+8 : off+8+2*qtd])
}

func (p *leitor) wstring() string {
	n := int(p.u16())
	s := utf16s(p.c.b[p.pos : p.pos+2*n])
	p.pos += 2 * n
	return s
}

// fragmento lê um fragmento BinXML (registro ou valor embutido) e devolve
// a árvore já com as substituições aplicadas.
func (p *leitor) fragmento() (*Elemento, error) {
	if p.c.prof++; p.c.prof > profMaxima {
		return nil, errors.New("aninhamento excessivo")
	}
	defer func() { p.c.prof-- }()
	var raiz *Elemento
	for p.pos < p.fim {
		t := p.c.b[p.pos]
		switch t {
		case 0x0F: // cabeçalho do fragmento
			p.pos += 4
		case 0x0C: // instância de modelo
			p.pos++
			e, err := p.instancia()
			if err != nil {
				return nil, err
			}
			raiz = e
		case 0x01, 0x41:
			partes, err := p.conteudo(-1)
			if err != nil {
				return nil, err
			}
			for _, pt := range partes {
				if pt.elem != nil {
					raiz = aplicar(pt.elem, nil)
				}
			}
		case 0x00:
			p.pos++
			return raiz, nil
		default:
			return nil, fmt.Errorf("token inesperado 0x%02x no fragmento", t)
		}
		if raiz != nil && t == 0x0C {
			// depois da instância vem o fim do fragmento
			if p.pos < p.fim && p.c.b[p.pos] == 0x00 {
				p.pos++
			}
			return raiz, nil
		}
	}
	if raiz == nil {
		return nil, errors.New("fragmento sem elemento")
	}
	return raiz, nil
}

func (p *leitor) instancia() (*Elemento, error) {
	if p.c.prof++; p.c.prof > profMaxima {
		return nil, errors.New("aninhamento excessivo")
	}
	defer func() { p.c.prof-- }()
	p.pos++    // desconhecido
	p.pos += 4 // id do modelo
	defOff := int(p.u32())
	m, ok := p.c.modelos[uint32(defOff)]
	if defOff == p.pos {
		// definição inline: próximo(4) GUID(16) tamanho(4) dados
		tam := int(binary.LittleEndian.Uint32(p.c.b[defOff+20:]))
		if !ok {
			var err error
			if m, err = p.c.lerModelo(defOff); err != nil {
				return nil, err
			}
		}
		p.pos = defOff + 24 + tam
	} else if !ok {
		var err error
		if m, err = p.c.lerModelo(defOff); err != nil {
			return nil, err
		}
	}
	qtd := int(p.u32())
	if qtd > 4096 {
		return nil, errors.New("quantidade de substituições inválida")
	}
	desc := make([][2]int, qtd)
	for i := range desc {
		tam := int(p.u16())
		tipo := int(p.u8())
		p.pos++
		desc[i] = [2]int{tam, tipo}
	}
	vals := make([]valor, qtd)
	for i, d := range desc {
		if p.pos+d[0] > len(p.c.b) {
			return nil, errors.New("substituição além do chunk")
		}
		vals[i] = valor{tipo: byte(d[1]), b: p.c.b[p.pos : p.pos+d[0]], off: p.pos}
		p.pos += d[0]
	}
	for _, pt := range m.raiz {
		if pt.elem != nil {
			return aplicar(pt.elem, func(i int) (string, *Elemento, bool) { return p.c.formatar(vals, i) }), nil
		}
	}
	return nil, errors.New("modelo sem elemento raiz")
}

func (c *chunk) lerModelo(defOff int) (*modelo, error) {
	if defOff+24 > len(c.b) {
		return nil, errors.New("modelo fora do chunk")
	}
	tam := int(binary.LittleEndian.Uint32(c.b[defOff+20:]))
	ini := defOff + 24
	if ini+tam > len(c.b) {
		return nil, errors.New("modelo maior que o chunk")
	}
	p := &leitor{c: c, pos: ini, fim: ini + tam}
	var m modelo
	for p.pos < p.fim {
		switch p.c.b[p.pos] &^ 0x40 {
		case 0x0F:
			p.pos += 4
		case 0x00, 0x04:
			p.pos = p.fim
		default:
			partes, err := p.conteudo(-1)
			if err != nil {
				return nil, err
			}
			m.raiz = append(m.raiz, partes...)
		}
	}
	c.modelos[uint32(defOff)] = &m
	return &m, nil
}

// conteudo lê elementos, textos e substituições até um EndElement (0x04)
// ou fim de fragmento (0x00). profundidade -1 = nível superior (lê um elemento).
func (p *leitor) conteudo(nivel int) ([]parte, error) {
	var out []parte
	for p.pos < p.fim {
		t := p.c.b[p.pos]
		switch t &^ 0x40 {
		case 0x00:
			return out, nil
		case 0x04: // fim do elemento
			p.pos++
			return out, nil
		case 0x01:
			e, err := p.elemento()
			if err != nil {
				return nil, err
			}
			out = append(out, parte{sub: -1, elem: e})
			if nivel < 0 {
				return out, nil
			}
		case 0x05:
			p.pos++
			p.pos++ // tipo (sempre texto)
			out = append(out, parte{sub: -1, texto: p.wstring()})
		case 0x07: // CDATA
			p.pos++
			out = append(out, parte{sub: -1, texto: p.wstring()})
		case 0x08: // referência a caractere
			p.pos++
			out = append(out, parte{sub: -1, texto: string(rune(p.u16()))})
		case 0x09: // referência a entidade
			p.pos++
			out = append(out, parte{sub: -1, texto: entidade(p.nome())})
		case 0x0A: // instrução de processamento
			p.pos++
			p.nome()
		case 0x0B:
			p.pos++
			p.wstring()
		case 0x0D, 0x0E:
			p.pos++
			i := int(p.u16())
			p.pos++ // tipo
			out = append(out, parte{sub: i, opcional: t == 0x0E})
		case 0x0C:
			// instância de modelo aninhada fora de valor: raro; trata como fragmento
			p.pos++
			e, err := p.instancia()
			if err != nil {
				return nil, err
			}
			out = append(out, parte{sub: -1, elem: &noh{pronto: e}})
		case 0x0F:
			p.pos += 4
		default:
			return nil, fmt.Errorf("token BinXML desconhecido 0x%02x", t)
		}
	}
	return out, nil
}

func (p *leitor) elemento() (*noh, error) {
	if p.c.prof++; p.c.prof > profMaxima {
		return nil, errors.New("aninhamento excessivo")
	}
	defer func() { p.c.prof-- }()
	t := p.u8()
	p.pos += 2 // id de dependência
	p.pos += 4 // tamanho dos dados
	e := &noh{nome: p.nome()}
	if t&0x40 != 0 {
		p.pos += 4 // tamanho da lista de atributos
		for p.pos < p.fim && p.c.b[p.pos]&^0x40 == 0x06 {
			p.pos++
			a := atributo{nome: p.nome()}
			// valor do atributo: tokens de valor até o próximo atributo ou fechamento
			for p.pos < p.fim {
				vt := p.c.b[p.pos]
				switch vt &^ 0x40 {
				case 0x05:
					p.pos += 2
					a.valor = append(a.valor, parte{sub: -1, texto: p.wstring()})
					continue
				case 0x0D, 0x0E:
					p.pos++
					i := int(p.u16())
					p.pos++
					a.valor = append(a.valor, parte{sub: i, opcional: vt == 0x0E})
					continue
				case 0x08:
					p.pos++
					a.valor = append(a.valor, parte{sub: -1, texto: string(rune(p.u16()))})
					continue
				case 0x09:
					p.pos++
					a.valor = append(a.valor, parte{sub: -1, texto: entidade(p.nome())})
					continue
				}
				break
			}
			e.attrs = append(e.attrs, a)
		}
	}
	switch p.u8() {
	case 0x02: // fecha a tag de abertura: há conteúdo
		partes, err := p.conteudo(0)
		if err != nil {
			return nil, err
		}
		e.partes = partes
	case 0x03: // elemento vazio
	default:
		return nil, errors.New("elemento sem fechamento da tag de abertura")
	}
	return e, nil
}

func entidade(n string) string {
	switch n {
	case "amp":
		return "&"
	case "lt":
		return "<"
	case "gt":
		return ">"
	case "quot":
		return `"`
	case "apos":
		return "'"
	}
	return "&" + n + ";"
}

type resolver func(i int) (texto string, elem *Elemento, ok bool)

// aplicar instancia um nó do modelo com os valores das substituições.
func aplicar(n *noh, sub resolver) *Elemento {
	if n.pronto != nil {
		return n.pronto
	}
	e := &Elemento{Nome: n.nome}
	for _, a := range n.attrs {
		var sb strings.Builder
		presente := true
		for _, pt := range a.valor {
			if pt.sub >= 0 {
				if sub == nil {
					continue
				}
				s, _, ok := sub(pt.sub)
				if !ok && pt.opcional {
					presente = false
				}
				sb.WriteString(s)
			} else {
				sb.WriteString(pt.texto)
			}
		}
		if presente {
			if e.Attrs == nil {
				e.Attrs = map[string]string{}
			}
			e.Attrs[a.nome] = sb.String()
			e.ordemAt = append(e.ordemAt, a.nome)
		}
	}
	var sb strings.Builder
	for _, pt := range n.partes {
		switch {
		case pt.elem != nil:
			e.Filhos = append(e.Filhos, aplicar(pt.elem, sub))
		case pt.sub >= 0:
			if sub == nil {
				continue
			}
			s, filho, _ := sub(pt.sub)
			if filho != nil {
				e.Filhos = append(e.Filhos, filho)
			} else {
				sb.WriteString(s)
			}
		default:
			sb.WriteString(pt.texto)
		}
	}
	e.Texto = sb.String()
	return e
}

// ---- valores ----

func (c *chunk) formatar(vals []valor, i int) (string, *Elemento, bool) {
	if i < 0 || i >= len(vals) {
		return "", nil, false
	}
	v := vals[i]
	if v.tipo == 0x00 || len(v.b) == 0 && v.tipo != 0x01 {
		return "", nil, false
	}
	if v.tipo == 0x21 { // BinXML embutido
		p := &leitor{c: c, pos: v.off, fim: v.off + len(v.b)}
		e, err := p.fragmento()
		if err != nil || e == nil {
			return "", nil, false
		}
		return "", e, true
	}
	return formatarValor(v.tipo, v.b), nil, true
}

func formatarValor(tipo byte, b []byte) string {
	le := binary.LittleEndian
	if tipo&0x80 != 0 { // vetor
		base := tipo &^ 0x80
		var partes []string
		switch base {
		case 0x01:
			for _, s := range strings.Split(utf16s(b), "\x00") {
				if s != "" {
					partes = append(partes, s)
				}
			}
		default:
			if t := tamanhoFixo(base); t > 0 {
				for i := 0; i+t <= len(b); i += t {
					partes = append(partes, formatarValor(base, b[i:i+t]))
				}
			}
		}
		return strings.Join(partes, ", ")
	}
	switch tipo {
	case 0x01:
		return strings.TrimRight(utf16s(b), "\x00")
	case 0x02:
		return strings.TrimRight(string(b), "\x00")
	case 0x03:
		return strconv.Itoa(int(int8(b[0])))
	case 0x04:
		return strconv.Itoa(int(b[0]))
	case 0x05:
		return strconv.Itoa(int(int16(le.Uint16(b))))
	case 0x06:
		return strconv.Itoa(int(le.Uint16(b)))
	case 0x07:
		return strconv.Itoa(int(int32(le.Uint32(b))))
	case 0x08:
		return strconv.FormatUint(uint64(le.Uint32(b)), 10)
	case 0x09:
		return strconv.FormatInt(int64(le.Uint64(b)), 10)
	case 0x0A:
		return strconv.FormatUint(le.Uint64(b), 10)
	case 0x0B:
		return strconv.FormatFloat(float64(math.Float32frombits(le.Uint32(b))), 'g', -1, 32)
	case 0x0C:
		return strconv.FormatFloat(math.Float64frombits(le.Uint64(b)), 'g', -1, 64)
	case 0x0D:
		for _, x := range b { // BOOL de 32 bits: qualquer bit ligado é verdadeiro
			if x != 0 {
				return "true"
			}
		}
		return "false"
	case 0x0E:
		return strings.ToUpper(fmt.Sprintf("%x", b))
	case 0x0F:
		if len(b) < 16 {
			return ""
		}
		return fmt.Sprintf("{%08X-%04X-%04X-%04X-%X}", le.Uint32(b), le.Uint16(b[4:]), le.Uint16(b[6:]),
			binary.BigEndian.Uint16(b[8:]), b[10:16])
	case 0x10:
		if len(b) == 4 {
			return fmt.Sprintf("0x%x", le.Uint32(b))
		}
		return fmt.Sprintf("0x%x", le.Uint64(b))
	case 0x11:
		return filetime(le.Uint64(b)).Format(time.RFC3339Nano)
	case 0x12:
		if len(b) < 16 {
			return ""
		}
		t := time.Date(int(le.Uint16(b)), time.Month(le.Uint16(b[2:])), int(le.Uint16(b[6:])),
			int(le.Uint16(b[8:])), int(le.Uint16(b[10:])), int(le.Uint16(b[12:])), int(le.Uint16(b[14:]))*1e6, time.UTC)
		return t.Format(time.RFC3339Nano)
	case 0x13:
		return sid(b)
	case 0x14:
		return fmt.Sprintf("0x%x", le.Uint32(b))
	case 0x15:
		return fmt.Sprintf("0x%x", le.Uint64(b))
	}
	return strings.ToUpper(fmt.Sprintf("%x", b))
}

func tamanhoFixo(t byte) int {
	switch t {
	case 0x03, 0x04:
		return 1
	case 0x05, 0x06:
		return 2
	case 0x07, 0x08, 0x0B, 0x14:
		return 4
	case 0x09, 0x0A, 0x0C, 0x11, 0x15:
		return 8
	case 0x0F, 0x12:
		return 16
	}
	return 0
}

func sid(b []byte) string {
	if len(b) < 8 {
		return ""
	}
	n := int(b[1])
	var aut uint64
	for _, x := range b[2:8] {
		aut = aut<<8 | uint64(x)
	}
	s := fmt.Sprintf("S-%d-%d", b[0], aut)
	for i := 0; i < n && 8+4*i+4 <= len(b); i++ {
		s += "-" + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[8+4*i:])), 10)
	}
	return s
}

func filetime(v uint64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	const epoca = 116444736000000000 // 1601-01-01 até 1970-01-01, em 100 ns
	if v < epoca {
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
