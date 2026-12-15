package srum

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"testing"
	"time"
)

// bancoReal devolve o SRUDB.dat de testdata (origem em testdata/LEIAME.md).
func bancoReal(t testing.TB) []byte { return bancoDe(t, "SRUDB_win10.dat.gz") }

func bancoDe(t testing.TB, nome string) []byte {
	f, err := os.Open("testdata/" + nome)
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

// Os números esperados vêm da biblioteca dissect.esedb sobre o mesmo arquivo.
func TestLerBancoReal(t *testing.T) {
	b := bancoReal(t)
	d, err := Ler(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	if d.Sujo || d.Identificadores != 714 || len(d.Rede) != 96 || len(d.Aplicativos) != 562 {
		t.Fatalf("sujo %v, %d identificadores, %d amostras de rede, %d de aplicativo", d.Sujo, d.Identificadores, len(d.Rede), len(d.Aplicativos))
	}
	var env, rec, gravados, lidosFundo int64
	for _, x := range d.Rede {
		env += x.Enviados
		rec += x.Recebidos
	}
	for _, x := range d.Aplicativos {
		gravados += x.GravadosFrente
		lidosFundo += x.LidosFundo
	}
	if env != 30915348 || rec != 2411566640 || gravados != 11109812224 || lidosFundo != 102923264 {
		t.Errorf("totais: %d enviados, %d recebidos, %d gravados, %d lidos em segundo plano", env, rec, gravados, lidosFundo)
	}
	x := d.Rede[1]
	quer := UsoRede{ID: 2, Horario: time.Date(2022, 3, 10, 16, 35, 0, 0, time.UTC),
		Programa: `\device\harddiskvolume3\program files (x86)\microsoft\edgeupdate\microsoftedgeupdate.exe`, TipoPrograma: "programa",
		Usuario: "S-1-5-21-2212929841-2730996645-2649195864-1000", Interface: 1689399632855040, TipoInterface: "cabo (Ethernet)",
		Enviados: 1883, Recebidos: 4244}
	if x != quer {
		t.Errorf("amostra de rede 2:\n%+v\nesperado:\n%+v", x, quer)
	}
	if s := d.Rede[3]; s.Programa != "wisvc" || s.TipoPrograma != "serviço" || s.Usuario != "S-1-5-18" {
		t.Errorf("amostra de serviço: %+v", s)
	}
	if u := d.Rede[len(d.Rede)-1]; !u.Horario.Equal(time.Date(2022, 3, 10, 21, 10, 0, 0, time.UTC)) || u.Enviados != 2084 || u.Recebidos != 9055 {
		t.Errorf("última amostra de rede: %+v", u)
	}
	if a := d.Aplicativos[5]; a.ID != 87 || a.LidosFrente != 281600 || a.GravadosFrente != 4096 || a.TempoEmPrimeiro != 67018 || a.Programa == "" {
		t.Errorf("amostra de aplicativo: %+v", a)
	}
}

// Banco do Windows 11 24H2, com páginas de 4 KiB e a marca 0x1000 no contador
// de tags, que o leitor recusava. Os números esperados vêm do SrumECmd sobre o
// mesmo arquivo, dentro da máquina de onde ele saiu.
func TestLerBancoDoWindows11(t *testing.T) {
	b := bancoDe(t, "SRUDB_win11.dat.gz")
	d, err := Ler(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	if d.Identificadores != 192 || len(d.Rede) != 0 || len(d.Aplicativos) != 45 {
		t.Fatalf("%d identificadores, %d amostras de rede, %d de aplicativo", d.Identificadores, len(d.Rede), len(d.Aplicativos))
	}
	var lidos, gravados, gravadosFundo int64
	for _, x := range d.Aplicativos {
		lidos += x.LidosFrente
		gravados += x.GravadosFrente
		gravadosFundo += x.GravadosFundo
	}
	if lidos != 1657765376 || gravados != 722663936 || gravadosFundo != 0 {
		t.Errorf("totais: %d lidos, %d gravados, %d gravados em segundo plano", lidos, gravados, gravadosFundo)
	}
	if a := d.Aplicativos[0]; a.ID != 1 || a.Programa != "System" || a.Usuario != "S-1-5-18" || a.LidosFrente != 158208 ||
		a.GravadosFrente != 25107456 || !a.Horario.Equal(time.Date(2026, 12, 15, 5, 47, 0, 0, time.UTC)) {
		t.Errorf("primeira amostra de aplicativo: %+v", a)
	}
}

func TestSID(t *testing.T) {
	for hexa, quer := range map[string]string{
		"\x01\x01\x00\x00\x00\x00\x00\x05\x12\x00\x00\x00": "S-1-5-18",
		"\x01\x01\x00\x00\x00\x00\x00\x05\x13\x00\x00\x00": "S-1-5-19",
		"\x01\x05\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00": "", // cortado
		"": "",
	} {
		if got := SID([]byte(hexa)); got != quer {
			t.Errorf("%x: %q, esperado %q", hexa, got, quer)
		}
	}
	if TipoInterface(71<<48) != "Wi-Fi" || TipoInterface(0) != "" || TipoInterface(999<<48) != "tipo 999" {
		t.Error("tipo de interface")
	}
}

func TestBancoQueNaoESRUM(t *testing.T) {
	if _, err := Ler(bytes.NewReader(make([]byte, 20000)), 20000); err == nil {
		t.Error("arquivo sem assinatura devia falhar")
	}
}

func FuzzLer(f *testing.F) {
	b := bancoReal(f)
	f.Add(b[:64*4096])
	f.Fuzz(func(t *testing.T, d []byte) {
		// O trecho mutado substitui o começo do banco real: cabeçalho, catálogo
		// e as primeiras páginas de dados.
		c := append([]byte(nil), b...)
		copy(c, d)
		x, err := Ler(bytes.NewReader(c), int64(len(c)))
		if err == nil && x == nil {
			t.Fatal("sem erro e sem dados")
		}
	})
}
