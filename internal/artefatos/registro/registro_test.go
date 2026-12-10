package registro

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func gz(t testing.TB, p string) []byte {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", p+".gz"))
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

func TestShimcacheFormatos(t *testing.T) {
	casos := []struct {
		nome        string
		qtd         int
		primeiro    string
		outro       int
		outroContem string
	}{
		{"win7x86", 91, `LogonUI.exe`, 0, ""},
		{"win7x64", 304, `wuauclt.exe`, 0, ""},
		{"Win80", 104, `LogonUI.exe`, 0, ""},
		{"Win81", 1024, `java.exe`, 0, ""},
		{"Win10", 350, "vds.exe", 337, "Ngen.exe"},
		{"Win10Creators", 506, "nvstreg.exe", 349, "SLUI.exe"},
	}
	for _, c := range casos {
		es, err := InterpretarShimcache(gz(t, "shimcache/"+c.nome+".bin"))
		if err != nil {
			t.Errorf("%s: %v", c.nome, err)
			continue
		}
		if len(es) != c.qtd || !strings.Contains(es[0].Caminho, c.primeiro) {
			t.Errorf("%s: %d entradas, primeira %q", c.nome, len(es), es[0].Caminho)
		}
		if c.outroContem != "" && !strings.Contains(es[c.outro].Caminho, c.outroContem) {
			t.Errorf("%s: entrada %d = %q", c.nome, c.outro, es[c.outro].Caminho)
		}
		for i, e := range es {
			if e.Posicao != i || strings.HasPrefix(e.Caminho, `\??\`) {
				t.Fatalf("%s: entrada %d inválida: %+v", c.nome, i, e)
			}
		}
	}
}

func abrirWin11(t *testing.T, comLogs bool) *Hive {
	t.Helper()
	var logs [][]byte
	if comLogs {
		logs = [][]byte{gz(t, "win11/SYSTEM.LOG1"), gz(t, "win11/SYSTEM.LOG2")}
	}
	h, err := Abrir(gz(t, "win11/SYSTEM"), logs...)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestSystemWin11ComLogs(t *testing.T) {
	h := abrirWin11(t, true)
	if !h.Sujo || h.LogsUsados != 16 || ControlSet(h) != "ControlSet001" {
		t.Fatalf("sujo=%v logs=%d cs=%s", h.Sujo, h.LogsUsados, ControlSet(h))
	}
	es, err := Shimcache(h)
	if err != nil {
		t.Fatal(err)
	}
	exec, tab := 0, 0
	for _, e := range es {
		if e.Executado == "sim" {
			exec++
		}
		if strings.Contains(e.Caminho, "\t") {
			tab++
		}
	}
	// mesmos números exigidos pelos testes do AppCompatCacheParser
	quando := time.Date(2022, 2, 7, 7, 37, 13, 434150800, time.UTC)
	if len(es) != 359 || exec != 30 || tab != 151 ||
		es[0].Caminho != `C:\Windows\SoftwareDistribution\Download\Install\AM_Delta_Patch_1.357.209.0.exe` ||
		!es[0].Modificado.Equal(quando) || es[1].Caminho != `C:\Windows\System32\PickerHost.exe` {
		t.Errorf("shimcache: %d entradas, %d executadas, %d com tab, primeira %+v", len(es), exec, tab, es[0])
	}
	bam, err := BAM(h)
	if err != nil || len(bam) == 0 || !strings.HasSuffix(bam[0].Caminho, `explorer.exe`) || bam[0].Ultima.Year() != 2022 {
		t.Errorf("BAM: %v %+v", err, bam)
	}
	svs, err := Servicos(h)
	if err != nil || len(svs) < 500 {
		t.Fatalf("serviços: %v %d", err, len(svs))
	}
	achou := false
	for _, s := range svs {
		if s.Nome == "EventLog" {
			achou = s.Inicio == "automático" && s.DLL != "" && strings.Contains(strings.ToLower(s.Caminho), "svchost")
		}
	}
	if !achou {
		t.Error("serviço EventLog não interpretado corretamente")
	}
	auto := Autoexecucoes(h, "SYSTEM")
	if len(auto) == 0 || auto[0].Nome != "BootExecute" || auto[0].Comando != "autocheck autochk *" {
		t.Errorf("autoexecução: %+v", auto)
	}
	// sem logs, o hive sujo ainda abre (com o estado anterior)
	if _, err := Shimcache(abrirWin11(t, false)); err != nil {
		t.Errorf("sem logs: %v", err)
	}
}

func TestAmcacheComLogs(t *testing.T) {
	b := gz(t, "amcache/Amcache.hve")
	h, err := Abrir(b, gz(t, "amcache/Amcache.hve.LOG1"), gz(t, "amcache/Amcache.hve.LOG2"))
	if err != nil {
		t.Fatal(err)
	}
	es, err := Amcache(h)
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 124 || h.LogsUsados != 4 {
		t.Fatalf("%d entradas (esperado 124, como no AmcacheParser), %d logs", len(es), h.LogsUsados)
	}
	var od *EntradaAmcache
	for i := range es {
		if es[i].SHA1 == "57b7fc9bf59cf09a9c19ad0ce0a159746554d682" {
			od = &es[i]
		}
	}
	quando := time.Date(2022, 3, 10, 19, 46, 36, 256559900, time.UTC)
	if od == nil || od.Tamanho != 3060072 || !od.Registrado.Equal(quando) || !strings.HasSuffix(od.Caminho, `onedrivestandaloneupdater.exe`) {
		t.Errorf("entrada do OneDrive: %+v", od)
	}
	sem, _ := Abrir(b)
	es2, _ := Amcache(sem)
	if len(es2) != 123 {
		t.Errorf("sem logs: %d entradas (o log acrescenta uma)", len(es2))
	}
	if !bytes.Equal(b[:4], []byte("regf")) || b[4] != 24 {
		t.Error("o buffer original não pode ser alterado pela aplicação dos logs")
	}
}

func TestRot13EPastas(t *testing.T) {
	if rot13("P:\\Jvaqbjf\\flfgrz32\\pzq.rkr") != `C:\Windows\system32\cmd.exe` {
		t.Error("rot13")
	}
}

func TestMarvin32(t *testing.T) {
	// vetor de teste da implementação de referência (semente 0x004fb61a001bdbcc, "abc"): verificado aqui
	// indiretamente pelas entradas de log aceitas; garante só determinismo e sensibilidade a 1 bit.
	a, b := marvin32([]byte("triagem")), marvin32([]byte("triagen"))
	if a == b || a != marvin32([]byte("triagem")) {
		t.Error("marvin32")
	}
}

// FuzzHive: hives corrompidos nunca derrubam o leitor nem os intérpretes.
func FuzzHive(f *testing.F) {
	b := gz(f, "amcache/Amcache.hve")
	f.Add(b[:64*1024], 4200, byte(0xFF))
	f.Fuzz(func(t *testing.T, h []byte, pos int, val byte) {
		if len(h) < inicioBins || len(h) > 1<<20 {
			return
		}
		h = append([]byte(nil), h...)
		if pos >= 0 && pos < len(h) {
			h[pos] = val
		}
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("pânico: %v", r)
			}
		}()
		hv, err := Abrir(h)
		if err != nil {
			return
		}
		visitas := 0
		var andar func(k *Chave, prof int)
		andar = func(k *Chave, prof int) {
			if k == nil || prof > 12 || visitas > 2000 {
				return
			}
			visitas++
			k.Valores()
			subs, _ := k.Subchaves()
			for i, s := range subs {
				if i > 50 {
					break
				}
				andar(s, prof+1)
			}
		}
		andar(hv.Raiz(), 0)
		Amcache(hv)
		Shimcache(hv)
		Servicos(hv)
		USB(hv)
		BAM(hv)
		UserAssist(hv)
		Autoexecucoes(hv, "SOFTWARE")
	})
}
