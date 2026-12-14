package mft

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"os"
	"testing"
	"time"
	"unicode/utf16"
)

// registro monta um registro FILE de 1024 bytes com $STANDARD_INFORMATION,
// $FILE_NAME e $DATA, com a marca de fixup aplicada como no disco.
func registro(seq uint16, flags uint16, pai uint64, nome string, datas [4]uint64, residente bool, tam uint64) []byte {
	return registroNome(seq, flags, pai, nome, datas, [2]uint64{}, residente, tam)
}

// registroNome é como registro, mas grava também a criação e a modificação do
// $FILE_NAME.
func registroNome(seq uint16, flags uint16, pai uint64, nome string, datas [4]uint64, datasNome [2]uint64, residente bool, tam uint64) []byte {
	le := binary.LittleEndian
	r := make([]byte, 1024)
	copy(r, "FILE")
	le.PutUint16(r[4:], 0x30) // posição do vetor de fixup
	le.PutUint16(r[6:], 3)    // marca + 2 setores
	le.PutUint16(r[0x10:], seq)
	le.PutUint16(r[0x14:], 0x38)
	le.PutUint16(r[0x16:], flags)
	le.PutUint32(r[0x1C:], 1024)
	off := 0x38
	atributo := func(tipo uint32, valor []byte) {
		t := (0x18 + len(valor) + 7) &^ 7
		le.PutUint32(r[off:], tipo)
		le.PutUint32(r[off+4:], uint32(t))
		le.PutUint32(r[off+0x10:], uint32(len(valor)))
		le.PutUint16(r[off+0x14:], 0x18)
		copy(r[off+0x18:], valor)
		off += t
	}
	si := make([]byte, 48)
	for i, d := range datas {
		le.PutUint64(si[8*i:], d)
	}
	atributo(0x10, si)
	u := utf16.Encode([]rune(nome))
	fn := make([]byte, 66+2*len(u))
	le.PutUint64(fn, pai|1<<48)
	le.PutUint64(fn[8:], datasNome[0])
	le.PutUint64(fn[16:], datasNome[1])
	fn[64], fn[65] = byte(len(u)), 1
	for i, c := range u {
		le.PutUint16(fn[66+2*i:], c)
	}
	atributo(0x30, fn)
	if residente {
		atributo(0x80, make([]byte, tam))
	} else {
		le.PutUint32(r[off:], 0x80)
		le.PutUint32(r[off+4:], 0x48)
		r[off+8] = 1
		le.PutUint64(r[off+0x30:], tam)
		off += 0x48
	}
	le.PutUint32(r[off:], 0xFFFFFFFF)
	// fixup: o fim de cada setor recebe a marca e o valor original vai para o vetor
	le.PutUint16(r[0x30:], 0xBEEF)
	for i := 1; i <= 2; i++ {
		copy(r[0x30+2*i:], r[i*512-2:i*512])
		le.PutUint16(r[i*512-2:], 0xBEEF)
	}
	return r
}

func ft(t time.Time) uint64 { return uint64(t.UnixNano()/100) + 116444736000000000 }

func TestDatasETamanho(t *testing.T) {
	cr := time.Date(2026, 11, 3, 10, 0, 0, 123456700, time.UTC)
	mo, mu, ac := cr.Add(time.Hour), cr.Add(2*time.Hour), cr.Add(3*time.Hour)
	var img bytes.Buffer
	img.Write(registro(1, 3, 5, "Users", [4]uint64{ft(cr), ft(cr), ft(cr), ft(cr)}, true, 0))               // 0: diretório
	img.Write(registro(2, 1, 0, "relatório.docx", [4]uint64{ft(cr), ft(mo), ft(mu), ft(ac)}, false, 5<<30)) // 1: arquivo grande
	img.Write(registro(7, 0, 0, "apagado.exe", [4]uint64{ft(cr), ft(mo), 0, 1}, true, 300))                 // 2: apagado, datas inválidas
	img.Write(make([]byte, 1024))                                                                           // 3: vazio
	var rs []Registro
	if err := Percorrer(&img, func(x Registro) error { rs = append(rs, x); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(rs) != 3 {
		t.Fatalf("%d registros", len(rs))
	}
	if d := rs[0]; !d.Diretorio || !d.EmUso || d.Nome != "Users" || d.Tamanho != 0 || !d.Criacao.Equal(cr) {
		t.Errorf("diretório: %+v", d)
	}
	if a := rs[1]; a.Diretorio || a.Nome != "relatório.docx" || a.Tamanho != 5<<30 || !a.Criacao.Equal(cr) || !a.Modificacao.Equal(mo) || !a.MudancaMFT.Equal(mu) || !a.Acesso.Equal(ac) || a.Sequencia != 2 {
		t.Errorf("arquivo: %+v", a)
	}
	if a := rs[2]; a.EmUso || a.Tamanho != 300 || !a.MudancaMFT.IsZero() || !a.Acesso.IsZero() || !a.Modificacao.Equal(mo) {
		t.Errorf("apagado: %+v", a)
	}
}

func FuzzPercorrer(f *testing.F) {
	d := [4]uint64{ft(time.Now()), 0, 1 << 63, 5}
	f.Add(registro(1, 1, 5, "a.txt", d, true, 10))
	f.Add(registro(1, 3, 5, "pasta", d, false, 1<<40))
	f.Add(registroNome(1, 1, 5, "b.exe", d, [2]uint64{1 << 63, ft(time.Now())}, true, 10))
	if real := trechoReal(f); len(real) >= 68*1024 {
		f.Add(real[5*1024 : 6*1024])
		f.Add(real[64*1024 : 68*1024])
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = Percorrer(bytes.NewReader(b), func(x Registro) error {
			for _, h := range []time.Time{x.Criacao, x.Modificacao, x.MudancaMFT, x.Acesso, x.CriacaoNome, x.ModificacaoNome} {
				if !h.IsZero() && (h.Year() < 1970 || h.Year() > 60000) {
					t.Fatalf("data fora do intervalo: %v", h)
				}
			}
			return nil
		})
	})
}

// Arquivo com $ATTRIBUTE_LIST: o registro base só tem o nome curto e o
// conteúdo e o nome longo estão em registros de extensão.
func TestNomeLongoEConteudoEmExtensao(t *testing.T) {
	d := [4]uint64{ft(time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)), 0, 0, 0}
	base := registro(4, 1, 5, "AMD64_~1.DLL", d, true, 0)
	base[217] = 2 // tipo do nome: DOS (8.3)
	// tira o $DATA do registro base: o atributo vira o marcador de fim
	binary.LittleEndian.PutUint32(base[0x38+72+((0x18+66+2*12+7)&^7):], 0xFFFFFFFF)
	ext := registro(1, 1, 5, "amd64_biblioteca_com_nome_longo.dll", d, false, 123456)
	binary.LittleEndian.PutUint64(ext[0x20:], 1|4<<48) // extensão do registro 1, sequência 4
	var img bytes.Buffer
	img.Write(registro(1, 1, 5, "$MFT", d, false, 4096)) // registro 0
	img.Write(base)
	img.Write(ext)
	var com, tudo []Registro
	Percorrer(bytes.NewReader(img.Bytes()), func(x Registro) error { com = append(com, x); return nil })
	PercorrerTudo(bytes.NewReader(img.Bytes()), func(x Registro) error { tudo = append(tudo, x); return nil })
	com, tudo = com[1:], tudo[1:]
	if len(com) != 2 || len(tudo) != 2 {
		t.Fatalf("%d e %d registros", len(com), len(tudo))
	}
	if b := tudo[0]; !b.NomeDOS || b.TemDados || b.Extensao || b.Entrada != 1 {
		t.Errorf("base: %+v", b)
	}
	if e := tudo[1]; !e.Extensao || e.NomeDOS || e.Entrada != 1 || e.Sequencia != 4 || !e.TemDados || e.Tamanho != 123456 || e.Nome != "amd64_biblioteca_com_nome_longo.dll" {
		t.Errorf("extensão: %+v", e)
	}
	// na árvore, o nome longo vence, venha antes ou depois do curto
	for _, ordem := range [][]Registro{{tudo[0], tudo[1]}, {tudo[1], tudo[0]}} {
		a := NovaArvore()
		a.Definir(5, 5, 5, 5, ".")
		for _, x := range ordem {
			x.Diretorio = !x.Extensao
			a.Registrar(x)
		}
		if c, _ := a.Caminho(1, 4); !bytes.Contains([]byte(c), []byte("amd64_biblioteca_com_nome_longo.dll")) {
			t.Errorf("caminho com nome curto: %q", c)
		}
	}
}

// Pasta apagada com o registro ainda intacto: o NTFS soma 1 à sequência ao
// liberar o registro, e os filhos continuam apontando para a sequência antiga.
func TestCaminhoDePastaApagada(t *testing.T) {
	a := NovaArvore()
	a.Registrar(Registro{Entrada: 30, Sequencia: 2, Pai: 5, SeqPai: 5, Nome: "Windows", Diretorio: true, EmUso: true})
	// "CbsTemp" era 40-7; apagada, o registro passou a 40-8
	a.Registrar(Registro{Entrada: 40, Sequencia: 8, Pai: 30, SeqPai: 2, Nome: "CbsTemp", Diretorio: true})
	// "Sub" era 41-3, filha de 40-7; apagada junto
	a.Registrar(Registro{Entrada: 41, Sequencia: 4, Pai: 40, SeqPai: 7, Nome: "Sub", Diretorio: true})
	if c, ok := a.Caminho(41, 3); c != `\Windows\CbsTemp\Sub` || !ok {
		t.Errorf("filho de pasta apagada: %q %v", c, ok)
	}
	// registro reaproveitado: a sequência não bate, o caminho segue desconhecido
	if c, ok := a.Caminho(40, 5); ok || c != "?" {
		t.Errorf("referência antiga a registro reaproveitado: %q %v", c, ok)
	}
	// a pasta apagada não passa a valer como pasta em uso
	if a.Tem(40, 8) || a.Tem(40, 7) {
		t.Error("pasta apagada entrou como diretório em uso")
	}
}

func TestDatasDoNome(t *testing.T) {
	si := time.Date(2019, 3, 1, 10, 0, 0, 0, time.UTC)
	fn := time.Date(2027, 1, 10, 12, 0, 0, 123456700, time.UTC)
	var img bytes.Buffer
	img.Write(registroNome(1, 1, 5, "svchost.exe", [4]uint64{ft(si), ft(si), ft(si), ft(si)}, [2]uint64{ft(fn), ft(fn.Add(time.Second))}, true, 10))
	img.Write(registro(1, 1, 5, "sem-datas.txt", [4]uint64{ft(si)}, true, 10))
	var rs []Registro
	if err := Percorrer(&img, func(x Registro) error { rs = append(rs, x); return nil }); err != nil || len(rs) != 2 {
		t.Fatalf("registros: %d, erro %v", len(rs), err)
	}
	if a := rs[0]; !a.Criacao.Equal(si) || !a.CriacaoNome.Equal(fn) || !a.ModificacaoNome.Equal(fn.Add(time.Second)) {
		t.Errorf("datas do nome: %+v", a)
	}
	if a := rs[1]; !a.CriacaoNome.IsZero() || !a.ModificacaoNome.IsZero() {
		t.Errorf("nome sem datas devia ficar zerado: %+v", a)
	}
}

// trechoReal devolve os 72 primeiros registros de uma $MFT criada pelo
// ntfs-3g (origem em testdata/LEIAME.md).
func trechoReal(t testing.TB) []byte {
	f, err := os.Open("testdata/mft_ntfs3g_trecho.gz")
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

// Datas conferidas com o ntfsinfo do ntfs-3g sobre a mesma imagem.
func TestDatasDoNomeEmMFTReal(t *testing.T) {
	rs := map[uint64]Registro{}
	if err := Percorrer(bytes.NewReader(trechoReal(t)), func(x Registro) error {
		if !x.Extensao {
			rs[x.Entrada] = x
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	d := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range []struct {
		entrada                            uint64
		nome                               string
		criacao, criacaoNome, modificaNome string
	}{
		{5, ".", "2026-12-10T00:19:59Z", "2026-12-10T00:19:59Z", "2026-12-10T00:19:59Z"},
		{65, "pequenos", "2026-12-10T00:20:16.8884861Z", "2026-12-10T00:20:16.8884861Z", "2026-12-10T00:20:16.8884861Z"},
		{66, "Ana Souza", "2026-12-10T00:20:22.6873651Z", "2026-12-10T00:20:22.6873651Z", "2026-12-10T00:20:22.6873651Z"},
	} {
		x, ok := rs[c.entrada]
		if !ok || x.Nome != c.nome {
			t.Errorf("registro %d: %+v", c.entrada, x)
			continue
		}
		if !x.Criacao.Equal(d(c.criacao)) || !x.CriacaoNome.Equal(d(c.criacaoNome)) || !x.ModificacaoNome.Equal(d(c.modificaNome)) {
			t.Errorf("registro %d (%s): criação %s, criação do nome %s, modificação do nome %s", c.entrada, c.nome,
				x.Criacao.Format(time.RFC3339Nano), x.CriacaoNome.Format(time.RFC3339Nano), x.ModificacaoNome.Format(time.RFC3339Nano))
		}
	}
	// A pasta "pequenos" foi alterada depois de criada: a modificação do
	// $STANDARD_INFORMATION anda, a do $FILE_NAME fica na criação.
	if x := rs[65]; !x.Modificacao.After(x.ModificacaoNome) {
		t.Errorf("modificação do registro 65: %s x %s no nome", x.Modificacao, x.ModificacaoNome)
	}
	if len(rs) < 20 {
		t.Errorf("poucos registros com nome no trecho: %d", len(rs))
	}
}
