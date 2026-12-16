package main

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"path"
	"sort"
	"strings"
)

// Pacote RPM (formato 4): guia de 96 bytes, cabeçalho de assinatura (aqui só
// com tamanhos e resumos; a assinatura da release é a do SHA256SUMS),
// cabeçalho com os metadados e a carga em cpio comprimido com gzip.

const (
	rpmInt16            = 3
	rpmInt32            = 4
	rpmTexto            = 6
	rpmBin              = 7
	rpmLista            = 8
	rpmI18n             = 9
	rpmRegiaoAssinatura = 62
	rpmRegiaoCabecalho  = 63
)

type entradaRPM struct {
	tag, tipo, n uint32
	dados        []byte
}

type cabecalhoRPM struct{ entradas []entradaRPM }

func (c *cabecalhoRPM) texto(tag uint32, s string) {
	c.entradas = append(c.entradas, entradaRPM{tag, rpmTexto, 1, append([]byte(s), 0)})
}
func (c *cabecalhoRPM) i18n(tag uint32, s string) {
	c.entradas = append(c.entradas, entradaRPM{tag, rpmI18n, 1, append([]byte(s), 0)})
}
func (c *cabecalhoRPM) lista(tag uint32, ss []string) {
	var b []byte
	for _, s := range ss {
		b = append(append(b, s...), 0)
	}
	c.entradas = append(c.entradas, entradaRPM{tag, rpmLista, uint32(len(ss)), b})
}
func (c *cabecalhoRPM) int32s(tag uint32, vs ...uint32) {
	b := make([]byte, 4*len(vs))
	for i, v := range vs {
		binary.BigEndian.PutUint32(b[4*i:], v)
	}
	c.entradas = append(c.entradas, entradaRPM{tag, rpmInt32, uint32(len(vs)), b})
}
func (c *cabecalhoRPM) int16s(tag uint32, vs ...uint16) {
	b := make([]byte, 2*len(vs))
	for i, v := range vs {
		binary.BigEndian.PutUint16(b[2*i:], v)
	}
	c.entradas = append(c.entradas, entradaRPM{tag, rpmInt16, uint32(len(vs)), b})
}
func (c *cabecalhoRPM) bin(tag uint32, b []byte) {
	c.entradas = append(c.entradas, entradaRPM{tag, rpmBin, uint32(len(b)), b})
}

// bytes serializa o cabeçalho, com a região imutável que o rpm usa para
// conferir os resumos.
func (c *cabecalhoRPM) bytes(regiao uint32) []byte {
	es := append([]entradaRPM{}, c.entradas...)
	sort.SliceStable(es, func(i, j int) bool { return es[i].tag < es[j].tag })
	var indice, dados bytes.Buffer
	n := uint32(len(es) + 1)
	for _, e := range es {
		alinhar := map[uint32]int{rpmInt16: 2, rpmInt32: 4}[e.tipo]
		for alinhar > 0 && dados.Len()%alinhar != 0 {
			dados.WriteByte(0)
		}
		binary.Write(&indice, binary.BigEndian, [4]uint32{e.tag, e.tipo, uint32(dados.Len()), e.n})
		dados.Write(e.dados)
	}
	fim := uint32(dados.Len())
	binary.Write(&dados, binary.BigEndian, [4]uint32{regiao, rpmBin, uint32(-int32(16 * n)), 16})
	var out bytes.Buffer
	out.Write([]byte{0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0})
	binary.Write(&out, binary.BigEndian, [2]uint32{n, uint32(dados.Len())})
	binary.Write(&out, binary.BigEndian, [4]uint32{regiao, rpmBin, fim, 16})
	out.Write(indice.Bytes())
	out.Write(dados.Bytes())
	return out.Bytes()
}

func lancamentoRPM(pre string) string {
	if pre != "" {
		return "0." + pre
	}
	return "1"
}

// cpioNovo escreve a carga no formato cpio "newc".
func cpioNovo(itens []itemRPM) []byte {
	var b bytes.Buffer
	entrada := func(nome string, modo uint32, ino int, dados []byte) {
		nlink := 1
		if modo&0o170000 == 0o040000 {
			nlink = 2
		}
		fmt.Fprintf(&b, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x", ino, modo, 0, 0, nlink, dataFixa, len(dados), 0, 0, 0, 0, len(nome)+1, 0)
		b.WriteString(nome)
		b.WriteByte(0)
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
		b.Write(dados)
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
	}
	for i, it := range itens {
		entrada("."+it.caminho, it.modo, i+1, it.dados)
	}
	entrada("TRAILER!!!", 0, 0, nil)
	return b.Bytes()
}

type itemRPM struct {
	caminho string
	modo    uint32 // com o tipo (0100000 arquivo, 040000 pasta)
	dados   []byte
}

func montarRPM(num, pre, arq string, arqs []arquivo) ([]byte, error) {
	lanc := lancamentoRPM(pre)
	// O pacote é dono dos arquivos e da pasta de documentação; /usr/bin e
	// /usr/share/doc são do sistema.
	itens := []itemRPM{{"/usr/share/doc/" + nomePacote, 0o040755, nil}}
	for _, a := range arqs {
		itens = append(itens, itemRPM{a.caminho, 0o100000 | a.modo, a.dados})
	}
	sort.Slice(itens, func(i, j int) bool { return itens[i].caminho < itens[j].caminho })
	carga := cpioNovo(itens)
	cargaGz, err := gzipFixo(carga)
	if err != nil {
		return nil, err
	}

	var c cabecalhoRPM
	var tamanhos, datas, flags, verif, devs, inos, dirIdx []uint32
	var modos, rdevs []uint16
	var resumos, links, donos, grupos, linguas, bases, dirs []string
	total := 0
	for i, it := range itens {
		total += len(it.dados)
		tamanhos = append(tamanhos, uint32(len(it.dados)))
		datas = append(datas, dataFixa)
		modos = append(modos, uint16(it.modo))
		rdevs = append(rdevs, 0)
		flag := uint32(0)
		if strings.Contains(it.caminho, "/share/doc/") && it.modo&0o040000 == 0 {
			flag = 2 // documentação
		}
		flags = append(flags, flag)
		verif = append(verif, 0xffffffff)
		devs = append(devs, 1)
		inos = append(inos, uint32(i+1))
		res := ""
		if it.modo&0o040000 == 0 {
			h := sha256.Sum256(it.dados)
			res = hex.EncodeToString(h[:])
		}
		resumos = append(resumos, res)
		links, donos, grupos, linguas = append(links, ""), append(donos, "root"), append(grupos, "root"), append(linguas, "")
		dir := path.Dir(it.caminho) + "/"
		k := -1
		for j, d := range dirs {
			if d == dir {
				k = j
			}
		}
		if k < 0 {
			dirs = append(dirs, dir)
			k = len(dirs) - 1
		}
		dirIdx = append(dirIdx, uint32(k))
		bases = append(bases, path.Base(it.caminho))
	}
	hCarga := sha256.Sum256(cargaGz)
	c.lista(100, []string{"C"})
	c.texto(1000, nomePacote)
	c.texto(1001, num)
	c.texto(1002, lanc)
	c.i18n(1004, resumo)
	c.i18n(1005, descricao)
	c.int32s(1006, dataFixa)
	c.texto(1007, "localhost")
	c.int32s(1009, uint32(total))
	c.texto(1014, licenca)
	c.i18n(1016, "Applications/System")
	c.texto(1020, endereco)
	c.texto(1021, "linux")
	c.texto(1022, arq)
	c.int32s(1028, tamanhos...)
	c.int16s(1030, modos...)
	c.int16s(1033, rdevs...)
	c.int32s(1034, datas...)
	c.lista(1035, resumos)
	c.lista(1036, links)
	c.int32s(1037, flags...)
	c.lista(1039, donos)
	c.lista(1040, grupos)
	c.texto(1044, fmt.Sprintf("%s-%s-%s.src.rpm", nomePacote, num, lanc))
	c.int32s(1045, verif...)
	c.lista(1047, []string{nomePacote})
	exige := []string{"rpmlib(CompressedFileNames)", "rpmlib(FileDigests)", "rpmlib(PayloadFilesHavePrefix)"}
	c.int32s(1048, 0x0100000a, 0x0100000a, 0x0100000a)
	c.lista(1049, exige)
	c.lista(1050, []string{"3.0.4-1", "4.6.0-1", "4.0-1"})
	c.texto(1064, "4.18.0")
	c.int32s(1095, devs...)
	c.int32s(1096, inos...)
	c.lista(1097, linguas)
	c.int32s(1112, 0x08)
	c.lista(1113, []string{num + "-" + lanc})
	c.int32s(1116, dirIdx...)
	c.lista(1117, bases)
	c.lista(1118, dirs)
	c.texto(1124, "cpio")
	c.texto(1125, "gzip")
	c.texto(1126, "9")
	c.texto(1132, arq+"-redhat-linux-gnu")
	c.int32s(5011, 8) // SHA-256 nos resumos dos arquivos
	c.texto(5062, "utf-8")
	c.lista(5092, []string{hex.EncodeToString(hCarga[:])})
	c.int32s(5093, 8)
	cab := c.bytes(rpmRegiaoCabecalho)

	var s cabecalhoRPM
	h1 := sha1.Sum(cab)
	h256 := sha256.Sum256(cab)
	m := md5.New()
	m.Write(cab)
	m.Write(cargaGz)
	s.texto(269, hex.EncodeToString(h1[:]))
	s.texto(273, hex.EncodeToString(h256[:]))
	s.int32s(1000, uint32(len(cab)+len(cargaGz)))
	s.bin(1004, m.Sum(nil))
	s.int32s(1007, uint32(len(carga)))
	ass := s.bytes(rpmRegiaoAssinatura)
	for len(ass)%8 != 0 {
		ass = append(ass, 0)
	}

	var out bytes.Buffer
	guia := make([]byte, 96)
	copy(guia, []byte{0xed, 0xab, 0xee, 0xdb, 3, 0, 0, 0})
	binary.BigEndian.PutUint16(guia[8:], map[string]uint16{"x86_64": 1, "aarch64": 19}[arq])
	copy(guia[10:76], fmt.Sprintf("%s-%s-%s", nomePacote, num, lanc))
	binary.BigEndian.PutUint16(guia[76:], 1) // Linux
	binary.BigEndian.PutUint16(guia[78:], 5) // assinatura em cabeçalho
	out.Write(guia)
	out.Write(ass)
	out.Write(cab)
	out.Write(cargaGz)
	return out.Bytes(), nil
}
