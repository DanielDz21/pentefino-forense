package ese

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"os"
	"testing"
	"time"
)

// bancoReal devolve o SRUDB.dat usado também pelo pacote srum (origem em
// ../srum/testdata/LEIAME.md).
func bancoReal(t testing.TB) []byte {
	f, err := os.Open("../srum/testdata/SRUDB_win10.dat.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// As contagens e os valores esperados vêm da biblioteca dissect.esedb sobre o
// mesmo arquivo.
func TestBancoReal(t *testing.T) {
	d := bancoReal(t)
	b, err := Abrir(bytes.NewReader(d), int64(len(d)))
	if err != nil {
		t.Fatal(err)
	}
	if b.TamanhoPagina() != 4096 || b.Sujo {
		t.Errorf("página %d, sujo %v", b.TamanhoPagina(), b.Sujo)
	}
	linhas := map[string]int{"MSysObjects": 241, "MSysObjectsShadow": 241, "MSysObjids": 34, "MSysLocales": 7, "SruDbIdMapTable": 714, "SruDbCheckpointTable": 0,
		"{5C8CF1C7-7257-4F13-B223-970EF5939312}": 1660, "{7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}": 26, "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}": 562,
		"{DD6636C4-8929-4683-974E-22C046A43763}": 6, "{973F5D5C-1D90-4944-BE8E-24B94231A174}": 96, "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}": 0,
		"{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT": 0, "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA86}": 5}
	if len(b.Tabelas()) != len(linhas) {
		t.Errorf("tabelas: %v", b.Tabelas())
	}
	for nome, quer := range linhas {
		tb, ok := b.Tabela(nome)
		if !ok {
			t.Errorf("tabela %s ausente", nome)
			continue
		}
		n := 0
		if err := tb.Percorrer(func(Registro) error { n++; return nil }); err != nil || n != quer {
			t.Errorf("%s: %d registros (esperado %d), erro %v", nome, n, quer, err)
		}
	}

	// Colunas fixas, data e valor longo guardado à parte.
	ids, _ := b.Tabela("SruDbIdMapTable")
	if len(ids.Colunas) != 3 || ids.Colunas[2].Nome != "IdBlob" || ids.Colunas[2].Tipo != TipoBinarioLongo || ids.Colunas[2].ID != 256 {
		t.Fatalf("colunas de SruDbIdMapTable: %+v", ids.Colunas)
	}
	i := 0
	ids.Percorrer(func(r Registro) error {
		i++
		tipo, _ := r.Inteiro("IdType")
		indice, _ := r.Inteiro("IdIndex")
		blob, tem := r.Bytes("IdBlob")
		switch i {
		case 1:
			if tipo != 0 || indice != 1 || tem {
				t.Errorf("linha 1: tipo %d, índice %d, blob %v", tipo, indice, tem)
			}
		case 3:
			if s := TextoDe(blob); tipo != 0 || indice != 3 || s != "!!svchost.exe!1972/12/14:16:22:50!1c364![LocalServiceNetworkRestricted]" {
				t.Errorf("linha 3: tipo %d, índice %d, %q", tipo, indice, s)
			}
		case 4:
			if tipo != 3 || !bytes.Equal(blob, []byte{1, 1, 0, 0, 0, 0, 0, 5, 0x13, 0, 0, 0}) {
				t.Errorf("linha 4: tipo %d, blob %x", tipo, blob)
			}
		case 714:
			if s := TextoDe(blob); indice != 714 || s != "!!MRT.exe!2072/01/18:16:19:31!8af45d8!" {
				t.Errorf("linha 714: índice %d, %q", indice, s)
			}
		}
		if _, existe := r.Valor("ColunaQueNaoExiste"); existe {
			t.Error("coluna inexistente devolveu valor")
		}
		return nil
	})
	rede, _ := b.Tabela("{973F5D5C-1D90-4944-BE8E-24B94231A174}")
	primeiro := true
	rede.Percorrer(func(r Registro) error {
		if !primeiro {
			return nil
		}
		primeiro = false
		quando, ok := r.Data("TimeStamp")
		env, _ := r.Inteiro("BytesSent")
		rec, _ := r.Inteiro("BytesRecvd")
		luid, _ := r.Inteiro("InterfaceLuid")
		if !ok || !quando.Equal(time.Date(2022, 3, 10, 16, 35, 0, 0, time.UTC)) || env != 1721816 || rec != 131866573 || luid != 1689399632855040 {
			t.Errorf("primeira amostra de rede: %v %d %d %d", quando, env, rec, luid)
		}
		return nil
	})
}

func TestEntradaInvalida(t *testing.T) {
	d := bancoReal(t)
	for nome, mexer := range map[string]func([]byte) []byte{
		"vazio":             func(b []byte) []byte { return nil },
		"sem assinatura":    func(b []byte) []byte { b[4] = 0; return b },
		"página de 5 bytes": func(b []byte) []byte { binary.LittleEndian.PutUint32(b[236:], 5); return b },
		"formato antigo":    func(b []byte) []byte { binary.LittleEndian.PutUint32(b[232:], 2); return b },
		"só o cabeçalho":    func(b []byte) []byte { return b[:8192] },
		"catálogo zerado":   func(b []byte) []byte { clear(b[5*4096 : 6*4096]); return b },
	} {
		c := mexer(append([]byte(nil), d...))
		if _, err := Abrir(bytes.NewReader(c), int64(len(c))); err == nil {
			t.Errorf("%s: devia falhar", nome)
		}
	}
	// Árvore com ciclo: a raiz da tabela de identificadores aponta para si mesma.
	c := append([]byte(nil), d...)
	b, err := Abrir(bytes.NewReader(c), int64(len(c)))
	if err != nil {
		t.Fatal(err)
	}
	tb, _ := b.Tabela("{5C8CF1C7-7257-4F13-B223-970EF5939312}")
	p, err := b.pagina(tb.raiz)
	if err != nil || p.flags&pagFolha != 0 {
		t.Skip("a raiz desta tabela é folha; sem ramo para fechar o ciclo")
	}
	_, conteudo, _, ok := p.entrada(1, nil)
	if !ok || len(conteudo) < 4 {
		t.Fatal("entrada de ramo ilegível")
	}
	binary.LittleEndian.PutUint32(conteudo, tb.raiz) // conteudo aponta para dentro de p.dados
	copy(c[int64(tb.raiz+1)*4096:], p.dados)
	b2, _ := Abrir(bytes.NewReader(c), int64(len(c)))
	tb2, _ := b2.Tabela("{5C8CF1C7-7257-4F13-B223-970EF5939312}")
	if err := tb2.Percorrer(func(Registro) error { return nil }); err == nil {
		t.Error("árvore com ciclo devia dar erro")
	}
}

func TestCompactacaoDe7Bits(t *testing.T) {
	// "abc" em 7 bits: cabeçalho 0x08 | bits usados no último byte menos 1
	bits := []byte{0, 0, 0}
	for i, c := range []byte("abc") {
		for j := 0; j < 7; j++ {
			if c&(1<<j) != 0 {
				bits[(i*7+j)/8] |= 1 << ((i*7 + j) % 8)
			}
		}
	}
	v := append([]byte{0x08 | 4}, bits...) // 21 bits: o último byte usa 5, guardado como 4
	if d, tipo := expandir(v); tipo != compactado7Bits || string(d) != "abc" {
		t.Errorf("7 bits: %q (tipo %d)", d, tipo)
	}
	if _, tipo := expandir([]byte{0x18, 1, 2, 3}); tipo != compactadoXpress {
		t.Error("LZXPRESS devia ser reconhecido e não expandido")
	}
	if d, tipo := expandir([]byte("texto")); tipo != semCompactacao || string(d) != "texto" {
		t.Error("texto comum não é compactado")
	}
}

func FuzzRegistro(f *testing.F) {
	d := bancoReal(f)
	b, err := Abrir(bytes.NewReader(d), int64(len(d)))
	if err != nil {
		f.Fatal(err)
	}
	tb, _ := b.Tabela("MSysObjects")
	n := 0
	b.percorrer(tb.raiz, func(_, r []byte) error {
		if n++; n%40 == 1 {
			f.Add(append([]byte(nil), r...))
		}
		return nil
	})
	f.Fuzz(func(t *testing.T, r []byte) {
		if x, ok := tb.registro(r); ok {
			for _, c := range tb.Colunas {
				x.Inteiro(c.Nome)
				x.Texto(c.Nome)
				x.Data(c.Nome)
			}
		}
		expandir(r)
		TextoDe(r)
	})
}

func FuzzAbrir(f *testing.F) {
	d := bancoReal(f)
	f.Add(d[:24*4096])
	f.Fuzz(func(t *testing.T, ini []byte) {
		c := append([]byte(nil), d[:48*4096]...)
		copy(c, ini)
		b, err := Abrir(bytes.NewReader(c), int64(len(c)))
		if err != nil {
			return
		}
		for _, nome := range b.Tabelas() {
			tb, _ := b.Tabela(nome)
			tb.Percorrer(func(Registro) error { return nil })
		}
	})
}
