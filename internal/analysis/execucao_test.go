package analysis

import (
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func lerTeste(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasSuffix(p, ".gz") {
		z, err := gzip.NewReader(strings.NewReader(string(b)))
		if err != nil {
			t.Fatal(err)
		}
		if b, err = io.ReadAll(z); err != nil {
			t.Fatal(err)
		}
	}
	return string(b)
}

func TestArtefatosWindows(t *testing.T) {
	reg := filepath.Join("..", "artefatos", "registro", "testdata")
	pf := filepath.Join("..", "artefatos", "prefetch", "testdata", "Win10")
	col := coletaFalsaSO(t, "windows", "win", map[string]string{
		"registro/SYSTEM":      lerTeste(t, filepath.Join(reg, "win11", "SYSTEM.gz")),
		"registro/SYSTEM.LOG1": lerTeste(t, filepath.Join(reg, "win11", "SYSTEM.LOG1.gz")),
		"registro/SYSTEM.LOG2": lerTeste(t, filepath.Join(reg, "win11", "SYSTEM.LOG2.gz")),
		"arquivos/C/Windows/AppCompat/Programs/Amcache.hve":      lerTeste(t, filepath.Join(reg, "amcache", "Amcache.hve.gz")),
		"arquivos/C/Windows/AppCompat/Programs/Amcache.hve.LOG1": lerTeste(t, filepath.Join(reg, "amcache", "Amcache.hve.LOG1.gz")),
		"arquivos/C/Windows/AppCompat/Programs/Amcache.hve.LOG2": lerTeste(t, filepath.Join(reg, "amcache", "Amcache.hve.LOG2.gz")),
		"arquivos/C/Windows/Prefetch/CHROME.EXE-B3BA7868.pf":     lerTeste(t, filepath.Join(pf, "CHROME.EXE-B3BA7868.pf")),
		"arquivos/C/Windows/Prefetch/LIXO.pf":                    "não é prefetch",
	})
	r, err := Analisar(col, Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	w := r.Windows
	if w == nil {
		t.Fatal("sem artefatos do Windows")
	}
	cont := map[string]int{}
	for _, x := range w.Execucoes {
		cont[x.Fonte]++
	}
	if cont["Prefetch"] != 8 || cont["Shimcache"] != 359 || cont["BAM"] == 0 || cont["Amcache"] == 0 {
		t.Errorf("execuções por fonte: %v", cont)
	}
	if len(w.Hives) != 2 || !strings.Contains(strings.Join(w.Hives, " "), "log aplicada") {
		t.Errorf("hives: %v", w.Hives)
	}
	if len(w.Autoexec) == 0 {
		t.Error("sem pontos de autoexecução")
	}
	aviso := false
	for _, a := range r.Avisos {
		aviso = aviso || strings.Contains(a, "LIXO.pf")
	}
	if !aviso {
		t.Errorf("Prefetch inválido deveria gerar aviso: %v", r.Avisos)
	}
	out := t.TempDir()
	if _, err := r.Gravar(out, col); err != nil {
		t.Fatal(err)
	}
	html, _ := os.ReadFile(filepath.Join(out, "relatorio.html"))
	csv, _ := os.ReadFile(filepath.Join(out, "execucoes.csv"))
	if !strings.Contains(string(html), "Programas executados") || !strings.Contains(string(csv), "CHROME.EXE") {
		t.Error("relatório ou execucoes.csv sem as execuções")
	}
	for _, a := range r.Achados {
		t.Logf("%s %s %s", a.Severidade, a.Regra, a.Titulo)
	}
}

func TestRegrasExecucao(t *testing.T) {
	xs := []Execucao{
		{Fonte: "Prefetch", Programa: "MIMIKATZ.EXE", Caminho: `\VOLUME{x}\USERS\ANA\DOWNLOADS\MIMIKATZ.EXE`},
		{Fonte: "BAM", Programa: "x.exe", Caminho: `\Device\HarddiskVolume3\Users\ana\AppData\Local\Temp\x.exe`},
		{Fonte: "Shimcache", Programa: "y.exe", Caminho: `C:\Users\Public\y.exe`, Detalhe: "posição 1; marcado como executado: não"},
		{Fonte: "Amcache", Programa: "notepad.exe", Caminho: `c:\windows\system32\notepad.exe`},
	}
	as := regrasExecucao(xs)
	regras := map[string]Severidade{}
	for _, a := range as {
		regras[a.Regra+"|"+a.Titulo] = a.Severidade
	}
	if len(as) != 2 || regras["win.execucao.ferramenta|Execução de ferramenta associada a ataques: MIMIKATZ.EXE"] != Critica ||
		regras["win.execucao.caminho|Programa executado a partir de pasta temporária ou de usuário: x.exe"] != Media {
		t.Errorf("achados: %v", regras)
	}
}
