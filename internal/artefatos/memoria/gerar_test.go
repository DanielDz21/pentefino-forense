package memoria

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Gerador dos dados de teste do repositório. A imagem inteira de uma máquina
// tem centenas de megabytes; o que vai para testdata/ é um recorte dela, feito
// aqui: só as páginas de memória que a leitura toca, só os tipos do kernel que
// ela consulta e só os símbolos que ela usa. Nada é inventado: páginas, tipos
// (com os mesmos deslocamentos) e endereços saem da máquina de verdade.
//
//	lab/memoria/gerar.sh /tmp/mem && tar -xf /tmp/mem/ref.tar -C /tmp/mem
//	PENTEFINO_MEMORIA_LAB=/tmp/mem PENTEFINO_MEMORIA_GRAVAR=ubuntu_6.8 go test ./internal/artefatos/memoria -run GerarDadosDeTeste -v

// estruturasUsadas são as que o leitor consulta; o recorte do BTF leva estas
// e tudo o que elas contêm por valor.
var estruturasUsadas = []string{"task_struct", "cred", "mm_struct", "maple_tree", "maple_node", "maple_range_64", "maple_arange_64",
	"vm_area_struct", "file", "dentry", "inode", "vfsmount", "mount",
	"module", "module_memory", "module_layout", "kset", "kobject", "module_kobject", "files_struct", "fdtable", "socket", "sock"}

// simbolosUsados são os símbolos do kallsyms que o leitor consulta.
var simbolosUsados = map[string]bool{"linux_banner": true, "init_task": true, "init_top_pgt": true, "swapper_pg_dir": true, "_text": true, "_stext": true,
	"modules": true, "module_kset": true, "socket_file_ops": true, "init_net": true}

// arquivosDeReferencia são copiados da máquina para o recorte.
var arquivosDeReferencia = []string{"processos.txt", "mapas.txt", "proc_version", "modulos.txt", "sys_module.txt", "proc_net_tcp.txt", "sockets.txt"}

// anotador registra as páginas lidas (menos as leituras em bloco da busca inicial).
type anotador struct {
	r       io.ReaderAt
	paginas map[int64]bool
}

func (a *anotador) ReadAt(b []byte, off int64) (int, error) {
	if len(b) < 1<<20 {
		for p := off / TamPagina; p <= (off+int64(len(b))-1)/TamPagina; p++ {
			a.paginas[p] = true
		}
	}
	return a.r.ReadAt(b, off)
}

func TestGerarDadosDeTeste(t *testing.T) {
	dir, nome := os.Getenv("PENTEFINO_MEMORIA_LAB"), os.Getenv("PENTEFINO_MEMORIA_GRAVAR")
	if dir == "" || nome == "" {
		t.Skip("PENTEFINO_MEMORIA_LAB e PENTEFINO_MEMORIA_GRAVAR não definidos")
	}
	f, err := os.Open(filepath.Join(dir, "ram.bruta"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, _ := f.Stat()
	an := &anotador{r: f, paginas: map[int64]bool{}}
	img, _ := AbrirBruta(an, st.Size())
	k, ps := abrirDoLab(t, img, dir)
	conferirComReferencia(t, ps, dir)
	conferirFundo(t, k, ps, dir)
	var pg [16]byte
	_ = img.LerFisico(k.s["linux_banner"]-k.delta, pg[:]) // a página do texto de versão, que a busca lê em bloco
	_ = img.LerFisico(k.s["linux_banner"]-k.delta+400, pg[:])

	destino := filepath.Join("testdata", nome)
	if err := os.MkdirAll(destino, 0o755); err != nil {
		t.Fatal(err)
	}
	gravarGz := func(arq string, b []byte) {
		var z bytes.Buffer
		w, _ := gzip.NewWriterLevel(&z, gzip.BestCompression)
		w.Write(b)
		w.Close()
		if err := os.WriteFile(filepath.Join(destino, arq), z.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %d bytes (%d antes de compactar)", arq, z.Len(), len(b))
	}

	// Imagem LiME com uma faixa para cada sequência de páginas tocadas.
	var paginas []int64
	for p := range an.paginas {
		paginas = append(paginas, p)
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
	gravarGz("ram.lime.gz", lime.Bytes())
	gravarGz("btf_vmlinux.gz", recortarBTF(t, k.t))

	// Do kallsyms ficam as primeiras linhas (as de endereço fixo) e os símbolos usados.
	ks, _ := os.Open(filepath.Join(dir, "kallsyms"))
	defer ks.Close()
	var sel bytes.Buffer
	sc := bufio.NewScanner(ks)
	for n := 0; sc.Scan(); n++ {
		c := strings.Fields(sc.Text())
		if n < 40 || (len(c) == 3 && simbolosUsados[c[2]]) {
			sel.WriteString(sc.Text() + "\n")
		}
	}
	os.WriteFile(filepath.Join(destino, "kallsyms.txt"), sel.Bytes(), 0o644)
	for _, a := range arquivosDeReferencia {
		b, err := os.ReadFile(filepath.Join(dir, a))
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(destino, a), b, 0o644)
	}
	t.Logf("%d páginas de memória gravadas em %s", len(paginas), destino)
}

// recortarBTF escreve um BTF só com as estruturas usadas e o que elas contêm
// por valor. Ponteiros passam a apontar para void: o leitor só precisa do
// deslocamento e do tamanho dos campos.
func recortarBTF(t *testing.T, tp *Tipos) []byte {
	novoID := map[uint32]uint32{0: 0}
	var ordem []uint32
	var visitar func(id uint32)
	visitar = func(id uint32) {
		if _, ok := novoID[id]; ok || int(id) >= len(tp.tipos) {
			return
		}
		novoID[id] = uint32(len(ordem) + 1)
		ordem = append(ordem, id)
		x := tp.tipos[id]
		switch x.especie {
		case btfTypedef, btfVolatile, btfConst, btfRestrict, btfTypeTag:
			visitar(x.tamanho)
		case btfArray:
			visitar(binary.LittleEndian.Uint32(tp.dados[x.extra:]))
			visitar(binary.LittleEndian.Uint32(tp.dados[x.extra+4:]))
		case btfStruct, btfUnion:
			for i := 0; i < int(x.vlen); i++ {
				visitar(binary.LittleEndian.Uint32(tp.dados[x.extra+12*uint32(i)+4:]))
			}
		}
	}
	for _, n := range estruturasUsadas {
		if id, ok := tp.porNome[n]; ok {
			visitar(id)
		}
	}
	textos := []byte{0}
	posTexto := map[string]uint32{"": 0}
	texto := func(off uint32) uint32 {
		s := tp.texto(off)
		if p, ok := posTexto[s]; ok {
			return p
		}
		posTexto[s] = uint32(len(textos))
		textos = append(append(textos, s...), 0)
		return posTexto[s]
	}
	var tipos bytes.Buffer
	u32 := func(v uint32) { binary.Write(&tipos, binary.LittleEndian, v) }
	for _, id := range ordem {
		x := tp.tipos[id]
		info := uint32(x.especie)<<24 | uint32(x.vlen)
		if x.kflag {
			info |= 1 << 31
		}
		ref := x.tamanho
		switch x.especie {
		case btfPtr:
			ref = 0
		case btfTypedef, btfVolatile, btfConst, btfRestrict, btfTypeTag:
			ref = novoID[x.tamanho]
		case btfEnum, btfEnum64: // os nomes dos valores não interessam: fica só o tamanho
			info &^= 0xffff
		case btfFunc, btfFuncProto, btfVar, btfDatasec, btfDeclTag, btfFwd:
			t.Fatalf("tipo %d (espécie %d) não devia ser alcançado por valor", id, x.especie)
		}
		u32(texto(x.nome))
		u32(info)
		u32(ref)
		switch x.especie {
		case btfInt:
			u32(binary.LittleEndian.Uint32(tp.dados[x.extra:]))
		case btfArray:
			u32(novoID[binary.LittleEndian.Uint32(tp.dados[x.extra:])])
			u32(novoID[binary.LittleEndian.Uint32(tp.dados[x.extra+4:])])
			u32(binary.LittleEndian.Uint32(tp.dados[x.extra+8:]))
		case btfStruct, btfUnion:
			for i := uint32(0); i < uint32(x.vlen); i++ {
				o := x.extra + 12*i
				u32(texto(binary.LittleEndian.Uint32(tp.dados[o:])))
				u32(novoID[binary.LittleEndian.Uint32(tp.dados[o+4:])])
				u32(binary.LittleEndian.Uint32(tp.dados[o+8:]))
			}
		}
	}
	var out bytes.Buffer
	for _, v := range []any{uint16(0xEB9F), uint8(1), uint8(0), uint32(24), uint32(0), uint32(tipos.Len()), uint32(tipos.Len()), uint32(len(textos))} {
		binary.Write(&out, binary.LittleEndian, v)
	}
	out.Write(tipos.Bytes())
	out.Write(textos)
	// o recorte tem de dar os mesmos deslocamentos e tamanhos do BTF inteiro
	rec, err := LerBTF(out.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	conferidos := 0
	for _, n := range estruturasUsadas {
		id, ok := tp.porNome[n]
		if !ok {
			continue
		}
		x := tp.tipos[id]
		for i := uint32(0); i < uint32(x.vlen); i++ {
			campo := tp.texto(binary.LittleEndian.Uint32(tp.dados[x.extra+12*i:]))
			if campo == "" {
				continue
			}
			a, e1 := tp.Campo(n, campo)
			b, e2 := rec.Campo(n, campo)
			a.Estrutura, b.Estrutura = "", "" // o alvo dos ponteiros é o que o recorte deixa de fora
			if e1 != nil || e2 != nil || a != b {
				t.Fatalf("recorte do BTF diferente em %s.%s: %+v x %+v (%v %v)", n, campo, a, b, e1, e2)
			}
			conferidos++
		}
	}
	t.Logf("BTF recortado: %d tipos de %d, %d campos com deslocamento e tamanho iguais aos do original", len(ordem), len(tp.tipos), conferidos)
	return out.Bytes()
}
