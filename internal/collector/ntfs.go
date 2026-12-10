package collector

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"unicode/utf16"
)

// Leitor NTFS mínimo, só de leitura, para copiar do volume em modo bruto
// (\\.\C:) arquivos que o Windows mantém bloqueados ou que nem aparecem para
// a API comum: $MFT, $Extend\$UsnJrnl:$J, $LogFile, hives do registro.
// Trata $ATTRIBUTE_LIST (registros de extensão), data runs fragmentados e
// esparsos, diretórios grandes (índice $I30 em árvore B) e streams nomeados.
// Atributos comprimidos ou cifrados não são suportados e geram erro explícito.

const (
	atrAttributeList = 0x20
	atrFileName      = 0x30
	atrData          = 0x80
	atrIndexRoot     = 0x90
	atrIndexAlloc    = 0xA0
	atrFim           = 0xFFFFFFFF

	registroRaiz = 5
)

// volumeNTFS lê o volume em modo bruto, o que no Windows só é permitido a administradores.
type volumeNTFS struct {
	f           io.ReaderAt
	bytesSetor  int64
	tamCluster  int64
	mftLCN      int64
	tamRegistro int64
	tamIndice   int64

	mft *atributo // $DATA da própria $MFT, com todos os fragmentos
}

type trecho struct{ lcn, clusters int64 } // lcn < 0 = esparso

// atributo é um atributo NTFS já juntado a partir de todos os seus fragmentos.
type atributo struct {
	tipo      uint32
	nome      string
	residente bool
	valor     []byte // atributo residente
	flags     uint16
	vcnIni    int64
	runs      []trecho
	tamReal   int64
}

// alinhado faz leituras só em deslocamentos e tamanhos múltiplos de 4096 bytes,
// exigência do Windows para volumes abertos em modo bruto (\\.\C:), inclusive
// em discos de setor nativo de 4 KB.
type alinhado struct{ r io.ReaderAt }

const alinhamento = 4096

func (a alinhado) ReadAt(p []byte, off int64) (int, error) {
	if off%alinhamento == 0 && len(p)%alinhamento == 0 {
		return a.r.ReadAt(p, off)
	}
	ini := off - off%alinhamento
	fim := off + int64(len(p))
	if resto := fim % alinhamento; resto != 0 {
		fim += alinhamento - resto
	}
	tmp := make([]byte, fim-ini)
	n, err := a.r.ReadAt(tmp, ini)
	util := int64(n) - (off - ini)
	if util <= 0 {
		if err == nil {
			err = io.EOF
		}
		return 0, err
	}
	c := copy(p, tmp[off-ini:int64(n)])
	if c < len(p) {
		if err == nil {
			err = io.EOF
		}
		return c, err
	}
	return c, nil
}

func abrirNTFS(r io.ReaderAt) (*volumeNTFS, error) {
	r = alinhado{r}
	boot := make([]byte, 512)
	if _, err := r.ReadAt(boot, 0); err != nil {
		return nil, fmt.Errorf("lendo setor de boot: %w", err)
	}
	if string(boot[3:11]) != "NTFS    " {
		return nil, errors.New("o volume não é NTFS")
	}
	v := &volumeNTFS{f: r}
	v.bytesSetor = int64(binary.LittleEndian.Uint16(boot[0x0B:]))
	v.tamCluster = v.bytesSetor * int64(boot[0x0D])
	v.mftLCN = int64(binary.LittleEndian.Uint64(boot[0x30:]))
	tam := func(c int8) int64 {
		if c > 0 {
			return int64(c) * v.tamCluster
		}
		return 1 << uint(-c)
	}
	v.tamRegistro = tam(int8(boot[0x40]))
	v.tamIndice = tam(int8(boot[0x44]))
	if v.bytesSetor < 512 || v.tamCluster == 0 || v.tamRegistro < 512 || v.tamRegistro > 64<<10 || v.tamIndice < 512 {
		return nil, errors.New("geometria NTFS inválida")
	}
	if err := v.carregarMFT(); err != nil {
		return nil, err
	}
	return v, nil
}

// aplicarFixups restaura os dois últimos bytes de cada setor do registro (update sequence array).
func aplicarFixups(reg []byte, bytesSetor int64) error {
	if len(reg) < 8 {
		return errors.New("registro curto demais")
	}
	usaOff := int(binary.LittleEndian.Uint16(reg[4:]))
	usaQtd := int(binary.LittleEndian.Uint16(reg[6:]))
	if usaQtd == 0 || usaOff+2*usaQtd > len(reg) {
		return errors.New("update sequence array inválido")
	}
	for i := 1; i < usaQtd; i++ {
		fim := i*int(bytesSetor) - 2
		if fim+2 > len(reg) {
			break
		}
		if reg[fim] != reg[usaOff] || reg[fim+1] != reg[usaOff+1] {
			return errors.New("registro corrompido (update sequence não confere)")
		}
		copy(reg[fim:fim+2], reg[usaOff+2*i:usaOff+2*i+2])
	}
	return nil
}

func decodificarRuns(b []byte) ([]trecho, error) {
	var out []trecho
	var lcn int64
	for i := 0; i < len(b) && b[i] != 0; {
		h := b[i]
		nl, no := int(h&0x0F), int(h>>4)
		i++
		if nl == 0 || nl > 8 || no > 8 || i+nl+no > len(b) {
			return nil, errors.New("data run inválido")
		}
		var n int64
		for k := nl - 1; k >= 0; k-- {
			n = n<<8 | int64(b[i+k])
		}
		i += nl
		if n <= 0 {
			return nil, errors.New("data run com tamanho inválido")
		}
		if no == 0 {
			out = append(out, trecho{-1, n}) // esparso
			continue
		}
		var d int64
		for k := no - 1; k >= 0; k-- {
			d = d<<8 | int64(b[i+k])
		}
		if b[i+no-1]&0x80 != 0 { // extensão de sinal
			d -= int64(1) << (8 * uint(no))
		}
		i += no
		lcn += d
		if lcn < 0 {
			return nil, errors.New("data run aponta para antes do início do volume")
		}
		out = append(out, trecho{lcn, n})
	}
	return out, nil
}

// lerRuns lê len(buf) bytes a partir do deslocamento off do conteúdo descrito
// pelos runs; trechos esparsos viram zeros.
func (v *volumeNTFS) lerRuns(runs []trecho, off int64, buf []byte) error {
	var base int64
	for _, t := range runs {
		tam := t.clusters * v.tamCluster
		if len(buf) == 0 {
			return nil
		}
		if off < base+tam {
			ini := off - base
			n := min(int64(len(buf)), tam-ini)
			parte := buf[:n]
			if t.lcn < 0 {
				clear(parte)
			} else if _, err := v.f.ReadAt(parte, t.lcn*v.tamCluster+ini); err != nil && !errors.Is(err, io.EOF) {
				return fmt.Errorf("lendo cluster %d: %w", t.lcn+ini/v.tamCluster, err)
			}
			buf, off = buf[n:], off+n
		}
		base += tam
	}
	if len(buf) > 0 {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// registro lê o registro n da MFT, aplica as correções de setor e confere a assinatura.
func (v *volumeNTFS) registro(n int64) ([]byte, error) {
	reg := make([]byte, v.tamRegistro)
	if v.mft == nil {
		if n != 0 {
			return nil, errors.New("MFT ainda não carregada")
		}
		if _, err := v.f.ReadAt(reg, v.mftLCN*v.tamCluster); err != nil {
			return nil, fmt.Errorf("lendo registro 0 da MFT: %w", err)
		}
	} else if err := v.lerRuns(v.mft.runs, n*v.tamRegistro, reg); err != nil {
		return nil, fmt.Errorf("lendo registro %d da MFT: %w", n, err)
	}
	if string(reg[0:4]) != "FILE" {
		return nil, fmt.Errorf("registro %d da MFT sem assinatura FILE", n)
	}
	if err := aplicarFixups(reg, v.bytesSetor); err != nil {
		return nil, fmt.Errorf("registro %d: %w", n, err)
	}
	return reg, nil
}

func nomeUTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// atributosBrutos interpreta os atributos de um único registro, sem seguir $ATTRIBUTE_LIST.
func atributosBrutos(reg []byte) ([]atributo, error) {
	var out []atributo
	off := int(binary.LittleEndian.Uint16(reg[0x14:]))
	for off+4 <= len(reg) {
		tipo := binary.LittleEndian.Uint32(reg[off:])
		if tipo == atrFim {
			return out, nil
		}
		if off+16 > len(reg) {
			break
		}
		tam := int(binary.LittleEndian.Uint32(reg[off+4:]))
		if tam < 16 || off+tam > len(reg) {
			return nil, errors.New("atributo com tamanho inválido")
		}
		r := reg[off : off+tam]
		a := atributo{tipo: tipo, residente: r[8] == 0, flags: binary.LittleEndian.Uint16(r[0x0C:])}
		if nl, no := int(r[9]), int(binary.LittleEndian.Uint16(r[0x0A:])); nl > 0 {
			if no+2*nl > tam {
				return nil, errors.New("nome de atributo inválido")
			}
			a.nome = nomeUTF16(r[no : no+2*nl])
		}
		if a.residente {
			vt, vo := int(binary.LittleEndian.Uint32(r[0x10:])), int(binary.LittleEndian.Uint16(r[0x14:]))
			if vo+vt > tam {
				return nil, errors.New("valor residente inválido")
			}
			a.valor = r[vo : vo+vt]
			a.tamReal = int64(vt)
		} else {
			if tam < 0x40 {
				return nil, errors.New("atributo não residente curto demais")
			}
			a.vcnIni = int64(binary.LittleEndian.Uint64(r[0x10:]))
			a.tamReal = int64(binary.LittleEndian.Uint64(r[0x30:]))
			ro := int(binary.LittleEndian.Uint16(r[0x20:]))
			if ro >= tam {
				return nil, errors.New("data runs fora do atributo")
			}
			runs, err := decodificarRuns(r[ro:])
			if err != nil {
				return nil, err
			}
			a.runs = runs
		}
		out = append(out, a)
		off += tam
	}
	return nil, errors.New("registro sem marcador de fim de atributos")
}

// juntar combina fragmentos de um mesmo atributo não residente espalhados
// por registros de extensão, na ordem do VCN inicial.
func juntar(frag []atributo) []atributo {
	type chave struct {
		tipo uint32
		nome string
	}
	grupos := map[chave][]atributo{}
	var ordem []chave
	var out []atributo
	for _, a := range frag {
		if a.residente {
			out = append(out, a)
			continue
		}
		k := chave{a.tipo, a.nome}
		if _, ok := grupos[k]; !ok {
			ordem = append(ordem, k)
		}
		grupos[k] = append(grupos[k], a)
	}
	for _, k := range ordem {
		g := grupos[k]
		sort.SliceStable(g, func(i, j int) bool { return g[i].vcnIni < g[j].vcnIni })
		a := g[0]
		a.runs = nil
		for _, f := range g {
			a.runs = append(a.runs, f.runs...)
		}
		out = append(out, a)
	}
	return out
}

// conteudo devolve o valor completo de um atributo (residente ou não), com limite de segurança.
func (v *volumeNTFS) conteudo(a atributo, limite int64) ([]byte, error) {
	if a.residente {
		return a.valor, nil
	}
	if a.flags&0x00FF != 0 || a.flags&0x4000 != 0 {
		return nil, errors.New("atributo comprimido ou cifrado: não suportado")
	}
	if a.tamReal < 0 || a.tamReal > limite {
		return nil, fmt.Errorf("atributo grande demais (%d bytes)", a.tamReal)
	}
	b := make([]byte, a.tamReal)
	return b, v.lerRuns(a.runs, 0, b)
}

// carregarMFT monta o $DATA completo da $MFT, seguindo $ATTRIBUTE_LIST se houver.
func (v *volumeNTFS) carregarMFT() error {
	reg, err := v.registro(0)
	if err != nil {
		return err
	}
	attrs, err := atributosBrutos(reg)
	if err != nil {
		return fmt.Errorf("registro 0 da MFT: %w", err)
	}
	var lista *atributo
	for i, a := range attrs {
		if a.tipo == atrData && a.nome == "" && !a.residente {
			if v.mft == nil || a.vcnIni == 0 {
				c := a
				v.mft = &c // o primeiro fragmento basta para ler os registros de extensão
			}
		}
		if a.tipo == atrAttributeList {
			lista = &attrs[i]
		}
	}
	if v.mft == nil || v.mft.vcnIni != 0 {
		return errors.New("atributo $DATA da MFT não encontrado")
	}
	if lista == nil {
		return nil
	}
	todos, err := v.seguirLista(0, attrs, *lista)
	if err != nil {
		return fmt.Errorf("$ATTRIBUTE_LIST da MFT: %w", err)
	}
	for _, a := range todos {
		if a.tipo == atrData && a.nome == "" {
			c := a
			v.mft = &c
			return nil
		}
	}
	return errors.New("atributo $DATA da MFT não encontrado após $ATTRIBUTE_LIST")
}

// seguirLista lê os registros de extensão citados na $ATTRIBUTE_LIST e devolve
// todos os atributos do arquivo já juntados.
func (v *volumeNTFS) seguirLista(base int64, proprios []atributo, lista atributo) ([]atributo, error) {
	b, err := v.conteudo(lista, 16<<20)
	if err != nil {
		return nil, err
	}
	frag := append([]atributo(nil), proprios...)
	lidos := map[int64]bool{base: true}
	for off := 0; off+26 <= len(b); {
		tam := int(binary.LittleEndian.Uint16(b[off+4:]))
		if tam < 26 || off+tam > len(b) {
			return nil, errors.New("entrada inválida")
		}
		ref := int64(binary.LittleEndian.Uint64(b[off+16:]) & 0xFFFFFFFFFFFF)
		off += tam
		if lidos[ref] {
			continue
		}
		lidos[ref] = true
		if len(lidos) > 4096 {
			return nil, errors.New("registros de extensão demais")
		}
		reg, err := v.registro(ref)
		if err != nil {
			return nil, err
		}
		if dono := int64(binary.LittleEndian.Uint64(reg[0x20:]) & 0xFFFFFFFFFFFF); dono != base {
			return nil, fmt.Errorf("registro de extensão %d pertence a %d, não a %d", ref, dono, base)
		}
		ext, err := atributosBrutos(reg)
		if err != nil {
			return nil, fmt.Errorf("registro de extensão %d: %w", ref, err)
		}
		frag = append(frag, ext...)
	}
	var semLista []atributo
	for _, a := range frag {
		if a.tipo != atrAttributeList {
			semLista = append(semLista, a)
		}
	}
	return juntar(semLista), nil
}

// arquivoNTFS é um registro da MFT em uso, com seus atributos.
type arquivoNTFS struct {
	num   int64
	seq   uint16
	dir   bool
	attrs []atributo
}

func (v *volumeNTFS) abrirRegistro(n int64) (*arquivoNTFS, error) {
	reg, err := v.registro(n)
	if err != nil {
		return nil, err
	}
	flags := binary.LittleEndian.Uint16(reg[0x16:])
	if flags&1 == 0 {
		return nil, fmt.Errorf("registro %d não está em uso", n)
	}
	attrs, err := atributosBrutos(reg)
	if err != nil {
		return nil, fmt.Errorf("registro %d: %w", n, err)
	}
	for _, a := range attrs {
		if a.tipo == atrAttributeList {
			if attrs, err = v.seguirLista(n, attrs, a); err != nil {
				return nil, fmt.Errorf("registro %d: %w", n, err)
			}
			break
		}
	}
	return &arquivoNTFS{num: n, seq: binary.LittleEndian.Uint16(reg[0x10:]), dir: flags&2 != 0, attrs: juntar(attrs)}, nil
}

func (f *arquivoNTFS) atributo(tipo uint32, nome string) (atributo, bool) {
	for _, a := range f.attrs {
		if a.tipo == tipo && strings.EqualFold(a.nome, nome) {
			return a, true
		}
	}
	return atributo{}, false
}

type entradaDir struct {
	nome string
	ref  int64
	seq  uint16
	dir  bool
}

// listar devolve as entradas do diretório percorrendo a árvore B do índice $I30
// a partir da raiz (blocos não alcançáveis, com entradas apagadas, são ignorados).
func (v *volumeNTFS) listar(d *arquivoNTFS) ([]entradaDir, error) {
	raiz, ok := d.atributo(atrIndexRoot, "$I30")
	if !ok || !raiz.residente || len(raiz.valor) < 32 {
		return nil, fmt.Errorf("registro %d não é diretório", d.num)
	}
	tamBloco := int64(binary.LittleEndian.Uint32(raiz.valor[8:]))
	if tamBloco < 512 || tamBloco > 64<<10 {
		tamBloco = v.tamIndice
	}
	var alloc *atributo
	if a, ok := d.atributo(atrIndexAlloc, "$I30"); ok {
		alloc = &a
	}
	var out []entradaDir
	visitados := map[int64]bool{}
	var noh func(b []byte, prof int) error
	var sub func(vcn int64, prof int) error
	noh = func(b []byte, prof int) error {
		if prof > 32 {
			return errors.New("índice de diretório profundo demais")
		}
		if len(b) < 16 {
			return errors.New("nó de índice inválido")
		}
		ini := int(binary.LittleEndian.Uint32(b[0:]))
		fim := int(binary.LittleEndian.Uint32(b[4:]))
		if fim > len(b) {
			fim = len(b)
		}
		for off := ini; off+16 <= fim; {
			tam := int(binary.LittleEndian.Uint16(b[off+8:]))
			chave := int(binary.LittleEndian.Uint16(b[off+10:]))
			fl := binary.LittleEndian.Uint32(b[off+12:])
			if tam < 16 || off+tam > fim {
				return errors.New("entrada de índice inválida")
			}
			if fl&1 != 0 { // tem subnó
				vcn := int64(binary.LittleEndian.Uint64(b[off+tam-8:]))
				if err := sub(vcn, prof); err != nil {
					return err
				}
			}
			if fl&2 != 0 { // última entrada do nó
				break
			}
			if chave >= 0x42 && off+16+chave <= fim {
				k := b[off+16 : off+16+chave]
				nl := int(k[0x40])
				ns := k[0x41]
				if 0x42+2*nl <= len(k) && ns != 2 { // ignora nomes DOS 8.3
					ref := binary.LittleEndian.Uint64(b[off:])
					out = append(out, entradaDir{nome: nomeUTF16(k[0x42 : 0x42+2*nl]),
						ref: int64(ref & 0xFFFFFFFFFFFF), seq: uint16(ref >> 48),
						dir: binary.LittleEndian.Uint32(k[0x38:])&0x10000000 != 0})
				}
			}
			off += tam
		}
		return nil
	}
	sub = func(vcn int64, prof int) error {
		if alloc == nil {
			return errors.New("índice aponta para bloco sem $INDEX_ALLOCATION")
		}
		pos := vcn * v.tamCluster
		if tamBloco < v.tamCluster {
			pos = vcn * 512
		}
		if visitados[pos] {
			return errors.New("ciclo no índice do diretório")
		}
		visitados[pos] = true
		bloco := make([]byte, tamBloco)
		if err := v.lerRuns(alloc.runs, pos, bloco); err != nil {
			return err
		}
		if string(bloco[0:4]) != "INDX" {
			return fmt.Errorf("bloco de índice sem assinatura INDX (VCN %d)", vcn)
		}
		if err := aplicarFixups(bloco, v.bytesSetor); err != nil {
			return err
		}
		return noh(bloco[0x18:], prof+1)
	}
	if err := noh(raiz.valor[16:], 0); err != nil {
		return nil, err
	}
	return out, nil
}

// ArquivoNTFS é um arquivo (ou stream) encontrado no volume.
type ArquivoNTFS struct {
	Caminho string // \pasta\arquivo[:stream]
	tamanho int64
	attr    atributo
}

// encontrar resolve um padrão como \Users\*\NTUSER.DAT ou \$Extend\$UsnJrnl:$J.
// "*" e "?" valem dentro de um componente; a comparação ignora maiúsculas.
func (v *volumeNTFS) encontrar(padrao string) ([]ArquivoNTFS, error) {
	padrao = strings.ReplaceAll(padrao, "/", `\`)
	stream := ""
	partes := strings.Split(strings.Trim(padrao, `\`), `\`)
	if i := strings.LastIndex(partes[len(partes)-1], ":"); i >= 0 {
		stream = partes[len(partes)-1][i+1:]
		partes[len(partes)-1] = partes[len(partes)-1][:i]
	}
	type no struct {
		caminho string
		ref     int64
	}
	atuais := []no{{"", registroRaiz}}
	for i, p := range partes {
		ultimo := i == len(partes)-1
		var prox []no
		for _, d := range atuais {
			reg, err := v.abrirRegistro(d.ref)
			if err != nil {
				return nil, err
			}
			ents, err := v.listar(reg)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", d.caminho+`\`, err)
			}
			vistos := map[int64]bool{}
			for _, e := range ents {
				if e.nome == "." || e.ref == d.ref || vistos[e.ref] {
					continue
				}
				if ok, _ := path.Match(strings.ToLower(p), strings.ToLower(e.nome)); !ok {
					continue
				}
				if !ultimo && !e.dir {
					continue
				}
				vistos[e.ref] = true
				prox = append(prox, no{d.caminho + `\` + e.nome, e.ref})
			}
		}
		atuais = prox
	}
	var out []ArquivoNTFS
	for _, n := range atuais {
		f, err := v.abrirRegistro(n.ref)
		if err != nil {
			return nil, err
		}
		if f.dir {
			continue
		}
		a, ok := f.atributo(atrData, stream)
		if !ok {
			continue
		}
		if _, wof := f.atributo(atrData, "WofCompressedData"); wof && stream == "" {
			// CompactOS/WOF: o conteúdo real está comprimido noutro stream e o
			// $DATA principal é só um buraco esparso. Copiar daria um arquivo de zeros.
			a.flags |= 0x0001
		}
		c := n.caminho
		if stream != "" {
			c += ":" + a.nome
		}
		out = append(out, ArquivoNTFS{Caminho: c, tamanho: a.tamReal, attr: a})
	}
	return out, nil
}

// copiar grava o conteúdo do arquivo em w. Com pularEsparsoInicial, o trecho
// esparso do início (comum no $UsnJrnl:$J) não é gravado e seu tamanho é devolvido.
func (v *volumeNTFS) copiar(ctx context.Context, a ArquivoNTFS, w io.Writer, pularEsparsoInicial bool) (omitido int64, err error) {
	at := a.attr
	if at.residente {
		_, err = w.Write(at.valor)
		return 0, err
	}
	if at.flags&0x00FF != 0 || at.flags&0x4000 != 0 {
		return 0, errors.New("arquivo comprimido ou cifrado pelo NTFS: não suportado na leitura bruta")
	}
	var pos int64
	if pularEsparsoInicial {
		for _, t := range at.runs {
			if t.lcn >= 0 {
				break
			}
			pos += t.clusters * v.tamCluster
		}
		pos = min(pos, at.tamReal)
	}
	omitido = pos
	buf := make([]byte, 4<<20)
	for pos < at.tamReal {
		if ctx.Err() != nil {
			return omitido, ctx.Err()
		}
		n := min(int64(len(buf)), at.tamReal-pos)
		if err := v.lerRuns(at.runs, pos, buf[:n]); err != nil {
			return omitido, err
		}
		if _, err := w.Write(buf[:n]); err != nil {
			return omitido, err
		}
		pos += n
	}
	return omitido, nil
}

// copiarMFT grava a $MFT do volume do sistema lida diretamente do disco.
func copiarMFT(ctx context.Context, _ Env, w io.Writer) error {
	f, err := abrirVolumeSistema()
	if err != nil {
		return err
	}
	defer f.Close()
	return extrairMFT(ctx, f, w)
}

func abrirVolumeSistema() (*os.File, error) {
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	f, err := os.Open(`\\.\` + drive)
	if err != nil {
		return nil, fmt.Errorf("abrindo volume %s em modo bruto: %w", drive, err)
	}
	return f, nil
}

func extrairMFT(ctx context.Context, r io.ReaderAt, w io.Writer) error {
	v, err := abrirNTFS(r)
	if err != nil {
		return err
	}
	_, err = v.copiar(ctx, ArquivoNTFS{Caminho: `\$MFT`, tamanho: v.mft.tamReal, attr: *v.mft}, w, false)
	return err
}
