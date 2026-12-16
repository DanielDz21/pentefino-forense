package memoria

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// Gerador do recorte de teste do Windows, no mesmo espírito do gerar_test.go:
// a imagem inteira tem gigabytes; para testdata/ vão só as páginas de memória
// que a leitura toca, guardadas como imagem LiME (um cabeçalho por sequência
// de páginas). O perfil sai do PDB de verdade e vai para perfis/.
//
//	lab/memoria/windows/gerar.sh <ISO> <trabalho> /tmp/win      (e o ntkrnlmp.pdb do kernel em /tmp/win)
//	PENTEFINO_MEMORIA_LAB_WIN=/tmp/win PENTEFINO_MEMORIA_GRAVAR=windows_2022_20348 go test ./internal/artefatos/memoria -run GerarDadosDeTesteWindows -v
func TestGerarDadosDeTesteWindows(t *testing.T) {
	dir, nome := os.Getenv("PENTEFINO_MEMORIA_LAB_WIN"), os.Getenv("PENTEFINO_MEMORIA_GRAVAR")
	if dir == "" || nome == "" {
		t.Skip("PENTEFINO_MEMORIA_LAB_WIN e PENTEFINO_MEMORIA_GRAVAR não definidos")
	}
	f, err := os.Open(filepath.Join(dir, "ram.bruta"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, _ := f.Stat()
	an := &anotador{r: f, paginas: map[int64]bool{}}
	img, _ := AbrirBruta(an, st.Size())
	v, err := VarrerWindows(img)
	if err != nil {
		t.Fatal(err)
	}
	pdb, err := os.ReadFile(filepath.Join(dir, "ntkrnlmp.pdb"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := LerPDB(pdb)
	if err != nil {
		t.Fatal(err)
	}
	pf, err := p.Perfil()
	if err != nil {
		t.Fatal(err)
	}
	w, err := AbrirWindows(img, v, pf)
	if err != nil {
		t.Fatal(err)
	}
	ps, err := w.Processos(true)
	if err != nil {
		t.Fatal(err)
	}
	fora, err := w.VarrerProcessos(ps, true)
	if err != nil {
		t.Fatal(err)
	}
	conferirComReferenciaWindows(t, ps, fora, filepath.Join(dir, "referencia.txt"))
	antesDoFundo := len(an.paginas)
	_, modsFora := conferirFundoWindows(t, w, ps, filepath.Join(dir, "referencia.txt"))
	t.Logf("páginas anotadas: %d até os processos, %d com os módulos e a região injetada", antesDoFundo, len(an.paginas))
	// as varreduras leem em bloco e não passam pelo anotador: entram à mão as
	// páginas do que elas acharam (tabelas de páginas, identificações do
	// kernel e estruturas de processo fora da lista)
	marcar := func(fis, n uint64) {
		for pg := fis / TamPagina; pg <= (fis+n-1)/TamPagina; pg++ {
			an.paginas[int64(pg)] = true
		}
	}
	for _, d := range v.DTBs {
		marcar(d, TamPagina)
	}
	for _, rs := range v.Registros {
		for _, r := range rs {
			marcar(r, 64)
		}
	}
	for _, q := range fora {
		marcar(q.fisico, pf.Tamanhos["_EPROCESS"])
	}
	for _, m := range modsFora {
		marcar(m.fisico, pf.Tamanhos["_KLDR_DATA_TABLE_ENTRY"])
	}

	destino := filepath.Join("testdata", nome)
	if err := os.MkdirAll(destino, 0o755); err != nil {
		t.Fatal(err)
	}
	var paginas []int64
	for pg := range an.paginas {
		paginas = append(paginas, pg)
	}
	sort.Slice(paginas, func(i, j int) bool { return paginas[i] < paginas[j] })
	var lime bytes.Buffer
	for i := 0; i < len(paginas); {
		j := i
		for j+1 < len(paginas) && paginas[j+1] == paginas[j]+1 {
			j++
		}
		ini, n := uint64(paginas[i])*TamPagina, uint64(j-i+1)*TamPagina
		var cab [cabecalhoLiME]byte
		binary.LittleEndian.PutUint32(cab[0:], magicaLiME)
		binary.LittleEndian.PutUint32(cab[4:], 1)
		binary.LittleEndian.PutUint64(cab[8:], ini)
		binary.LittleEndian.PutUint64(cab[16:], ini+n-1)
		lime.Write(cab[:])
		b := make([]byte, n)
		if _, err := f.ReadAt(b, int64(ini)); err != nil {
			t.Fatal(err)
		}
		lime.Write(b)
		i = j + 1
	}
	var z bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&z, gzip.BestCompression)
	zw.Write(lime.Bytes())
	zw.Close()
	if err := os.WriteFile(filepath.Join(destino, "ram.lime.gz"), z.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	ref, _ := os.ReadFile(filepath.Join(dir, "referencia.txt"))
	os.WriteFile(filepath.Join(destino, "referencia.txt"), bytes.ReplaceAll(ref, []byte("\r"), nil), 0o644)
	var zp bytes.Buffer
	zw, _ = gzip.NewWriterLevel(&zp, gzip.BestCompression)
	zw.Write(recortarPDB(t, p))
	zw.Close()
	if err := os.WriteFile(filepath.Join(destino, "ntkrnlmp_recorte.pdb.gz"), zp.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	perfil, _ := json.MarshalIndent(pf, "", " ")
	if err := os.WriteFile(filepath.Join("perfis", pf.GUID+".json"), append(perfil, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	faixas := 1
	for i := 1; i < len(paginas); i++ {
		if paginas[i] != paginas[i-1]+1 {
			faixas++
		}
	}
	if faixas >= maxFaixas {
		t.Errorf("o recorte tem %d faixas; o leitor aceita até %d", faixas, maxFaixas)
	}
	t.Logf("%d faixas", faixas)
	t.Logf("%d páginas (%d bytes, %d compactados) em %s; perfil %s.json com %d bytes", len(paginas), lime.Len(), z.Len(), destino, pf.GUID, len(perfil))
}

// recortarPDB escreve um PDB só com o que o perfil consulta: as estruturas
// usadas e o que elas contêm por valor (ponteiros passam a apontar para void),
// os símbolos públicos usados e os cabeçalhos de seção. Os registros de tipo
// são os do PDB original, com os índices renumerados.
func recortarPDB(t *testing.T, p *PDB) []byte {
	novo := map[uint32]uint32{}
	var ordem []uint32
	var visitar func(id uint32)
	visitarLista := func(c []byte) {
		for len(c) >= 4 {
			switch binary.LittleEndian.Uint16(c) {
			case lfMember:
				visitar(binary.LittleEndian.Uint32(c[4:]))
				_, n, _ := numero(c[8:])
				c = c[8+n+len(textoC(c[8+n:]))+1:]
			case lfIndex:
				visitar(binary.LittleEndian.Uint32(c[4:]))
				c = c[8:]
			case lfEnumerate:
				_, n, _ := numero(c[4:])
				c = c[4+n+len(textoC(c[4+n:]))+1:]
			case lfNestType:
				visitar(binary.LittleEndian.Uint32(c[4:]))
				c = c[8+len(textoC(c[8:]))+1:]
			default:
				t.Fatalf("lista de campos com espécie %#x", binary.LittleEndian.Uint16(c))
			}
			for len(c) > 0 && c[0] >= 0xf0 {
				c = c[1:]
			}
		}
	}
	visitar = func(id uint32) {
		if _, ok := novo[id]; ok || id < 0x1000 {
			return
		}
		esp, c := p.registro(id)
		// primeiro o que o registro usa: num PDB um tipo só cita índices menores que o dele
		switch esp {
		case lfModifier, lfBitfield:
			visitar(binary.LittleEndian.Uint32(c))
		case lfArray:
			visitar(binary.LittleEndian.Uint32(c))
			visitar(binary.LittleEndian.Uint32(c[4:]))
		case lfStructure, lfClass, lfUnion:
			visitar(binary.LittleEndian.Uint32(c[4:]))
		case lfEnum:
			visitar(binary.LittleEndian.Uint32(c[4:]))
			visitar(binary.LittleEndian.Uint32(c[8:]))
		case lfFieldList:
			visitarLista(c)
		case lfPointer:
		default:
			t.Fatalf("tipo %#x de espécie %#x alcançado por valor", id, esp)
		}
		novo[id] = uint32(len(ordem)) + 0x1000
		ordem = append(ordem, id)
		if d := p.definicao(id); d != id { // declaração antecipada: leva a definição junto
			visitar(d)
		}
	}
	for _, e := range []string{"_EPROCESS", "_KPROCESS", "_MMVAD_SHORT", "_MMVAD", "_SUBSECTION", "_CONTROL_AREA", "_FILE_OBJECT",
		"_RTL_BALANCED_NODE", "_PEB", "_RTL_USER_PROCESS_PARAMETERS", "_KLDR_DATA_TABLE_ENTRY"} {
		visitar(p.porNome[e])
	}
	tr := func(id uint32) uint32 {
		if id < 0x1000 {
			return id
		}
		n, ok := novo[id]
		if !ok {
			t.Fatalf("tipo %#x sem número novo", id)
		}
		return n
	}
	var tipos bytes.Buffer
	for _, id := range ordem {
		pos := p.tipos[id-0x1000]
		tam := uint32(binary.LittleEndian.Uint16(p.tpi[pos:]))
		r := append([]byte{}, p.tpi[pos:pos+2+tam]...)
		c := r[4:]
		troca := func(o int) { binary.LittleEndian.PutUint32(c[o:], tr(binary.LittleEndian.Uint32(c[o:]))) }
		switch binary.LittleEndian.Uint16(r[2:]) {
		case lfModifier, lfBitfield:
			troca(0)
		case lfPointer:
			binary.LittleEndian.PutUint32(c, 0x0003) // void
		case lfArray:
			troca(0)
			troca(4)
		case lfStructure, lfClass:
			troca(4)
			binary.LittleEndian.PutUint32(c[8:], 0)
			binary.LittleEndian.PutUint32(c[12:], 0)
		case lfUnion:
			troca(4)
		case lfEnum:
			troca(4)
			troca(8)
		case lfFieldList:
			for o := 0; o+4 <= len(c); {
				switch binary.LittleEndian.Uint16(c[o:]) {
				case lfMember:
					troca(o + 4)
					_, n, _ := numero(c[o+8:])
					o += 8 + n + len(textoC(c[o+8+n:])) + 1
				case lfIndex:
					troca(o + 4)
					o += 8
				case lfEnumerate:
					_, n, _ := numero(c[o+4:])
					o += 4 + n + len(textoC(c[o+4+n:])) + 1
				case lfNestType:
					troca(o + 4)
					o += 8 + len(textoC(c[o+8:])) + 1
				}
				for o < len(c) && c[o] >= 0xf0 {
					o++
				}
			}
		}
		tipos.Write(r)
	}
	le := binary.LittleEndian
	u32s := func(vs ...uint32) []byte {
		b := make([]byte, 4*len(vs))
		for i, v := range vs {
			le.PutUint32(b[4*i:], v)
		}
		return b
	}
	dbiOrig, _ := p.stream(3)
	idade := le.Uint32(dbiOrig[8:])
	info := append(u32s(20000404, 0, idade), p.guid...)
	tpi := append(make([]byte, 56), tipos.Bytes()...)
	copy(tpi, u32s(20040203, 56, 0x1000, 0x1000+uint32(len(ordem)), uint32(tipos.Len())))
	le.PutUint16(tpi[20:], 0xffff)
	le.PutUint16(tpi[22:], 0xffff)
	dbi := make([]byte, 64+22)
	copy(dbi, u32s(0xffffffff, 19990903, idade))
	le.PutUint16(dbi[12:], 0xffff)
	le.PutUint16(dbi[16:], 0xffff)
	le.PutUint16(dbi[20:], 5) // stream dos registros de símbolo
	le.PutUint32(dbi[48:], 22)
	le.PutUint16(dbi[58:], 0x8664)
	for i := 0; i < 11; i++ {
		le.PutUint16(dbi[64+2*i:], 0xffff)
	}
	le.PutUint16(dbi[64+10:], 6) // stream dos cabeçalhos de seção
	posOpc := 64 + uint64(le.Uint32(dbiOrig[24:])) + uint64(le.Uint32(dbiOrig[28:])) + uint64(le.Uint32(dbiOrig[32:])) + uint64(le.Uint32(dbiOrig[36:])) + uint64(le.Uint32(dbiOrig[40:])) + uint64(le.Uint32(dbiOrig[52:]))
	secoes, _ := p.stream(int(le.Uint16(dbiOrig[posOpc+10:])))
	recOrig, _ := p.stream(int(le.Uint16(dbiOrig[20:])))
	var simb bytes.Buffer
	for pos := 0; pos+4 <= len(recOrig); {
		tam := int(le.Uint16(recOrig[pos:]))
		if le.Uint16(recOrig[pos+2:]) == sPub32 {
			for _, s := range simbolosDoPerfil {
				if textoC(recOrig[pos+14:pos+2+tam]) == s {
					simb.Write(recOrig[pos : pos+2+tam])
				}
			}
		}
		pos += 2 + tam
	}
	// arquivo MSF: cabeçalho, dois blocos do mapa de blocos livres, os dados das streams, o diretório e a lista dos blocos dele
	const bl = 4096
	streams := [][]byte{nil, info, tpi, dbi, nil, simb.Bytes(), secoes}
	arq := make([]byte, 3*bl)
	var dir bytes.Buffer
	dir.Write(u32s(uint32(len(streams))))
	for _, s := range streams {
		dir.Write(u32s(uint32(len(s))))
	}
	gravar := func(b []byte) (blocos []uint32) {
		for o := 0; o < len(b); o += bl {
			blocos = append(blocos, uint32(len(arq)/bl))
			pedaco := make([]byte, bl)
			copy(pedaco, b[o:])
			arq = append(arq, pedaco...)
		}
		return
	}
	for _, s := range streams {
		dir.Write(u32s(gravar(s)...))
	}
	tamDir := uint32(dir.Len())
	blocosDir := gravar(dir.Bytes())
	mapa := gravar(u32s(blocosDir...))
	copy(arq, magicaMSF)
	copy(arq[32:], u32s(bl, 1, uint32(len(arq)/bl), tamDir, 0, mapa[0]))

	rec, err := LerPDB(arq)
	if err != nil {
		t.Fatal(err)
	}
	a, err1 := p.Perfil()
	b, err2 := rec.Perfil()
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if err1 != nil || err2 != nil || !bytes.Equal(ja, jb) {
		t.Fatalf("o perfil do PDB recortado é diferente do original (%v %v):\n%s\n%s", err1, err2, ja, jb)
	}
	t.Logf("PDB recortado: %d tipos de %d, %d bytes; perfil idêntico ao do PDB inteiro", len(ordem), len(p.tipos), len(arq))
	return arq
}
