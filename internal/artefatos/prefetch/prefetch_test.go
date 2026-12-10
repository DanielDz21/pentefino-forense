package prefetch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type esperado struct {
	Pasta, Arquivo, Exe, Hash, Ult, Serial string
	Tam, Exec, Vols, Arqs, Dirs            int
}

func TestConfereComPECmd(t *testing.T) {
	b, err := os.ReadFile("testdata/esperado_pecmd.json")
	if err != nil {
		t.Fatal(err)
	}
	var casos []esperado
	if err := json.Unmarshal(b, &casos); err != nil {
		t.Fatal(err)
	}
	for _, c := range casos {
		t.Run(c.Pasta+"/"+c.Arquivo, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", c.Pasta, c.Arquivo))
			if err != nil {
				t.Fatal(err)
			}
			p, err := Ler(raw)
			if err != nil {
				t.Fatal(err)
			}
			ult, _ := time.Parse(time.RFC3339Nano, c.Ult)
			if p.Executavel != c.Exe || strings.TrimLeft(p.Hash, "0") != c.Hash || int(p.Tamanho) != c.Tam || p.Execucoes != c.Exec ||
				!p.UltimasExec[0].Equal(ult) || len(p.Volumes) != c.Vols {
				t.Errorf("obtido %s %s %d exec=%d ult=%v vols=%d; esperado %+v", p.Executavel, p.Hash, p.Tamanho, p.Execucoes,
					p.UltimasExec[0], len(p.Volumes), c)
			}
			if c.Arqs > 0 && len(p.Arquivos) != c.Arqs {
				t.Errorf("arquivos: %d, esperado %d", len(p.Arquivos), c.Arqs)
			}
			if c.Serial != "" && p.Volumes[0].Serial != c.Serial {
				t.Errorf("serial %s, esperado %s", p.Volumes[0].Serial, c.Serial)
			}
			if c.Dirs > 0 && len(p.Volumes[0].Diretorios) != c.Dirs {
				t.Errorf("diretórios: %d, esperado %d", len(p.Volumes[0].Diretorios), c.Dirs)
			}
			if c.Pasta == "Win10" && !p.Comprimido {
				t.Error("arquivo do Windows 10 deveria estar comprimido (MAM)")
			}
		})
	}
}

func TestTodosWin10(t *testing.T) {
	arqs, _ := filepath.Glob("testdata/Win10/*.pf")
	if len(arqs) < 6 {
		t.Fatalf("amostras: %v", arqs)
	}
	for _, a := range arqs {
		b, _ := os.ReadFile(a)
		p, err := Ler(b)
		if err != nil {
			t.Errorf("%s: %v", a, err)
			continue
		}
		if p.Versao != 30 || p.Caminho() == "" || p.UltimaExecucao().Year() != 2016 {
			t.Errorf("%s: versão %d, caminho %q, última %v", a, p.Versao, p.Caminho(), p.UltimaExecucao())
		}
	}
}

func TestInvalido(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("MAM\x04\x10\x00\x00\x00curto"), []byte("isto não é prefetch, mas é longo o bastante para o cabeçalho de 84 bytes...........")} {
		if _, err := Ler(b); err == nil {
			t.Errorf("esperava erro para %q", b)
		}
	}
}

// FuzzLer: dados arbitrários (inclusive MAM) nunca podem derrubar o leitor.
func FuzzLer(f *testing.F) {
	for _, a := range []string{"testdata/Win10/CMD.EXE-D269B812.pf", "testdata/Win7/PING.EXE-B29F6629.pf"} {
		if b, err := os.ReadFile(a); err == nil {
			f.Add(b)
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			return
		}
		Ler(b)
	})
}
