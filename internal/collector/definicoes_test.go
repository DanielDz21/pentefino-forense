package collector

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var atualizar = flag.Bool("atualizar", false, "regrava os arquivos de referência em testdata/")

// instantaneo descreve um artefato de forma comparável, para detectar qualquer
// mudança no que a ferramenta coleta.
func instantaneo(arts []Artifact) []map[string]any {
	var out []map[string]any
	for _, a := range arts {
		m := map[string]any{"id": a.ID, "descricao": a.Description, "categoria": a.Category, "ordem": a.Order,
			"perfil": a.Profile.String(), "admin": a.NeedsAdmin, "saida": a.Output, "tempo_limite": a.Timeout.String()}
		if len(a.Cmd) > 0 {
			m["comando"] = describeCmd(a.Cmd)
		}
		if a.SkipLeadingSparse {
			m["omitir_esparso_inicial"] = true
		}
		for k, v := range map[string][]string{"arquivos": a.Paths, "sombra": a.Shadow, "exportar": a.Export, "ntfs": a.NTFS} {
			if len(v) > 0 {
				m[k] = v
			}
		}
		if a.Func != nil {
			m["nativo"] = a.Native
		}
		if a.MaxFileSize > 0 {
			m["max_arquivo"] = a.MaxFileSize
		}
		out = append(out, m)
	}
	return out
}

// TestDefinicoesReferencia garante que as definições embutidas produzem exatamente
// a lista de artefatos registrada em testdata/. Mudança intencional: rode
// go test ./internal/collector -run Referencia -atualizar e revise o diff.
func TestDefinicoesReferencia(t *testing.T) {
	for _, goos := range []string{"linux", "windows"} {
		arts, fontes, err := Carregar(goos, "")
		if err != nil {
			t.Fatal(err)
		}
		if len(fontes) != 6 {
			t.Errorf("%s: esperava 6 arquivos de definição, veio %d", goos, len(fontes))
		}
		got, _ := json.MarshalIndent(instantaneo(arts), "", "  ")
		ref := filepath.Join("testdata", "artefatos_"+goos+".json")
		if *atualizar {
			_ = os.MkdirAll("testdata", 0o755)
			if err := os.WriteFile(ref, append(got, '\n'), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(ref)
		if err != nil {
			t.Fatal(err)
		}
		// Checkouts com core.autocrlf trocam o fim de linha; o conteúdo é o que importa.
		norm := func(b []byte) string { return strings.TrimSpace(strings.ReplaceAll(string(b), "\r\n", "\n")) }
		if norm(want) != norm(got) {
			t.Errorf("%s: artefatos diferentes de %s; se a mudança for intencional, rode com -atualizar", goos, ref)
		}
	}
}

func escrever(t *testing.T, dir, nome, conteudo string) {
	t.Helper()
	p := filepath.Join(dir, nome)
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(conteudo), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDefinicoesExternas(t *testing.T) {
	dir := t.TempDir()
	escrever(t, dir, "equipe.yaml", `artefatos:
  - id: equipe.app
    descricao: Logs do sistema da empresa
    categoria: logs
    fase: logs
    arquivos: ['/opt/app/logs/*.log']
  - id: sistema.uname
    descricao: Kernel (substituído)
    categoria: sistema
    fase: sistema
    comando: [uname, -r]
    saida: sistema/uname.txt
  - id: logs.dmesg
    desativar: true
  - id: so.windows
    sistema: windows
    descricao: Só no Windows
    categoria: x
    fase: logs
    comando: [cmd]
    saida: x.txt
`)
	base := ForOS("linux")
	arts, fontes, err := Carregar("linux", dir)
	if err != nil {
		t.Fatal(err)
	}
	if !fontes[len(fontes)-1].Externa || len(fontes[len(fontes)-1].SHA256) != 64 {
		t.Errorf("fonte externa não registrada: %+v", fontes[len(fontes)-1])
	}
	byID := map[string]Artifact{}
	for _, a := range arts {
		byID[a.ID] = a
	}
	if len(arts) != len(base) { // +1 novo, -1 desativado
		t.Errorf("esperava %d artefatos, veio %d", len(base), len(arts))
	}
	if _, ok := byID["equipe.app"]; !ok {
		t.Error("artefato novo não carregado")
	}
	if _, ok := byID["logs.dmesg"]; ok {
		t.Error("artefato desativado continua na lista")
	}
	if _, ok := byID["so.windows"]; ok {
		t.Error("artefato de outro sistema carregado")
	}
	if d := byID["sistema.uname"].Description; d != "Kernel (substituído)" {
		t.Errorf("substituição não aplicada: %q", d)
	}
}

func TestDefinicoesInvalidas(t *testing.T) {
	casos := map[string]string{
		"campo desconhecido":    "artefatos:\n  - id: a.b\n    descricao: x\n    categoria: x\n    fase: logs\n    comandos: [ls]\n    saida: a.txt\n",
		"dois tipos":            "artefatos:\n  - id: a.b\n    descricao: x\n    categoria: x\n    fase: logs\n    comando: [ls]\n    arquivos: [/x]\n    saida: a.txt\n",
		"fase errada":           "artefatos:\n  - id: a.b\n    descricao: x\n    categoria: x\n    fase: disco\n    comando: [ls]\n    saida: a.txt\n",
		"saida fora":            "artefatos:\n  - id: a.b\n    descricao: x\n    categoria: x\n    fase: logs\n    comando: [ls]\n    saida: ../../a.txt\n",
		"saida repetida":        "artefatos:\n  - id: a.b\n    descricao: x\n    categoria: x\n    fase: logs\n    comando: [ls]\n    saida: sistema/uname.txt\n",
		"nativo inexistente":    "artefatos:\n  - id: a.b\n    descricao: x\n    categoria: x\n    fase: logs\n    nativo: magia\n    saida: a.txt\n",
		"powershell no linux":   "artefatos:\n  - id: a.b\n    descricao: x\n    categoria: x\n    fase: logs\n    powershell: Get-Date\n    saida: a.txt\n",
		"desativar inexistente": "artefatos:\n  - id: nao.existe\n    desativar: true\n",
	}
	for nome, conteudo := range casos {
		dir := t.TempDir()
		escrever(t, dir, "x.yaml", conteudo)
		if _, _, err := Carregar("linux", dir); err == nil {
			t.Errorf("%s: deveria falhar", nome)
		}
	}
}
