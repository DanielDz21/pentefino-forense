package jumplist

import (
	"os"
	"path/filepath"
	"testing"
)

func arquivo(t testing.TB, nome string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", nome))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Mesmos números exigidos pelos testes do projeto EricZimmerman/JumpList
// (base do JLECmd): entradas do diretório OLE, itens do DestList, fixados e
// versão do DestList.
func TestConfereComJLECmd(t *testing.T) {
	for _, e := range []struct {
		arq                               string
		diretorio, itens, fixados, versao int
	}{
		{"Win10_5f7b5f1e01b83767", 2, 0, 0, 0},
		{"Win10_7e4dca80246863e3", 3, 1, 0, 3},
		{"Win10_f01b4d95cf55d32a", 11, 9, 4, 3},
		{"Win7_1b4dd67f29cb1962", 6, 4, 0, 1},
		{"Win80_f01b4d95cf55d32a", 6, 4, 0, 1},
		{"Win81_f01b4d95cf55d32a", 6, 4, 0, 1},
		{"dtformats_1b4dd67f29cb1962", 9, 7, 0, 1},
		{"dtformats_9d1f905ce5044aee", 4, 2, 0, 3},
	} {
		a, err := LerAutomatica(arquivo(t, e.arq+".automaticDestinations-ms"))
		if err != nil {
			t.Errorf("%s: %v", e.arq, err)
			continue
		}
		if a.Diretorio != e.diretorio || len(a.Itens) != e.itens || a.Fixados != e.fixados || int(a.Versao) != e.versao {
			t.Errorf("%s: diretório=%d itens=%d fixados=%d versão=%d; esperado %+v", e.arq, a.Diretorio, len(a.Itens), a.Fixados, a.Versao, e)
		}
		comAtalho := 0
		for _, it := range a.Itens {
			if it.ErroAtalho != "" {
				t.Errorf("%s: atalho %d com erro: %s", e.arq, it.Numero, it.ErroAtalho)
			}
			if it.Atalho != nil {
				comAtalho++
			}
		}
		if e.itens > 0 && comAtalho != e.diretorio-2 {
			t.Errorf("%s: %d itens com atalho; esperado %d", e.arq, comAtalho, e.diretorio-2)
		}
	}
}

func TestValoresDoWindows10(t *testing.T) {
	a, err := LerAutomatica(arquivo(t, "Win10_f01b4d95cf55d32a.automaticDestinations-ms"))
	if err != nil {
		t.Fatal(err)
	}
	ordem := []uint32{7, 9, 8, 1, 2, 6, 5, 4, 3}
	for i, it := range a.Itens {
		if it.Numero != ordem[i] || it.Posicao != i {
			t.Errorf("item %d: número %d na posição %d; esperado número %d", i, it.Numero, it.Posicao, ordem[i])
		}
	}
	p := a.Itens[0]
	const f = "2006-01-02T15:04:05.0000000"
	if p.Caminho != `C:\Temp` || p.Maquina != "desktop-annfp9d" || p.MAC != "00:15:5d:01:6d:02" || p.Aberturas != 2 || p.Fixado ||
		p.Criacao.Format(f) != "2015-11-24T18:39:02.4912714" || p.UltimoUso.Format(f) != "2015-11-24T20:31:34.4475253" ||
		p.Atalho == nil || p.Atalho.Destino() != `C:\Temp` {
		t.Errorf("primeiro item inesperado: %+v", p)
	}
	if x := a.Itens[3]; !x.Fixado || x.Caminho != `C:\Users\e\Desktop` {
		t.Errorf("item fixado inesperado: %+v", x)
	}
	if Aplicativo("C/Users/e/x/f01b4d95cf55d32a.automaticDestinations-ms") != "Explorador de Arquivos" {
		t.Error("AppID do Explorador não reconhecido")
	}
}

func TestItensSemDroid(t *testing.T) {
	a, err := LerAutomatica(arquivo(t, "dtformats_9d1f905ce5044aee.automaticDestinations-ms"))
	if err != nil {
		t.Fatal(err)
	}
	p := a.Itens[0]
	if p.Caminho != "http://support.microsoft.com/kb/3124263" || p.Maquina != "" || p.MAC != "" || !p.Criacao.IsZero() ||
		p.UltimoUso.Format("2006-01-02T15:04:05.0000000") != "2016-01-17T13:08:08.2475045" {
		t.Errorf("item do Edge inesperado: %+v", p)
	}
}

func TestPersonalizada(t *testing.T) {
	as, err := LerPersonalizada(arquivo(t, "dtformats_5afe4de1b92fc382.customDestinations-ms"))
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 9 {
		t.Fatalf("%d atalhos; esperado 9", len(as))
	}
	for _, a := range as {
		if a.Destino() != `C:\Windows\System32\GettingStarted.exe` {
			t.Errorf("destino inesperado: %q", a.Destino())
		}
	}
	if as[0].Argumentos != "{A97AF2A4-8EF1-49C1-8B4C-68B8AE925549} http://go.microsoft.com/fwlink/?LinkID=139460" {
		t.Errorf("argumentos inesperados: %q", as[0].Argumentos)
	}
}

func TestInvalidos(t *testing.T) {
	if _, err := LerAutomatica(make([]byte, 600)); err == nil {
		t.Error("contêiner sem assinatura deveria dar erro")
	}
	if _, err := LerPersonalizada(nil); err == nil {
		t.Error("arquivo vazio deveria dar erro")
	}
	b := arquivo(t, "Win10_f01b4d95cf55d32a.automaticDestinations-ms")
	_, _ = LerAutomatica(b[:len(b)/2]) // cortado: erro ou resultado parcial, sem pânico
}

func FuzzLerAutomatica(f *testing.F) {
	arqs, _ := filepath.Glob("testdata/*.automaticDestinations-ms")
	for _, a := range arqs {
		b, _ := os.ReadFile(a)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = LerAutomatica(b)
		_, _ = LerPersonalizada(b)
	})
}
