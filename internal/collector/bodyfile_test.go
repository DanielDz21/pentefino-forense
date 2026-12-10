package collector

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBodyfile(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("metadados completos só no Linux")
	}
	d := t.TempDir()
	_ = os.MkdirAll(filepath.Join(d, "a", "b", "c"), 0o755)
	_ = os.WriteFile(filepath.Join(d, "a", "prog|com barra"), []byte("12345"), 0o4755)
	_ = os.Chmod(filepath.Join(d, "a", "prog|com barra"), 0o755|os.ModeSetuid)
	_ = os.WriteFile(filepath.Join(d, "a", "b", "c", "fundo"), nil, 0o600)
	_ = os.Symlink("/etc/passwd", filepath.Join(d, "a", "atalho"))
	quando := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	_ = os.Chtimes(filepath.Join(d, "a", "prog|com barra"), quando, quando.Add(-time.Hour))

	var b bytes.Buffer
	if err := bodyfile([]string{d, d}, 2)(context.Background(), Env{}, &b); err != nil {
		t.Fatal(err)
	}
	linhas := map[string][]string{}
	for _, l := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		f := strings.Split(l, "|")
		if len(f) != 11 || f[0] != "0" {
			t.Fatalf("linha fora do formato body 3.x: %q", l)
		}
		for _, n := range f[6:] {
			if _, err := strconv.ParseInt(n, 10, 64); err != nil {
				t.Fatalf("campo não numérico em %q", l)
			}
		}
		if linhas[f[1]] != nil {
			t.Errorf("caminho repetido: %s", f[1])
		}
		linhas[f[1]] = f
	}
	real, _ := filepath.EvalSymlinks(d)
	p := linhas[filepath.Join(real, "a", "prog%7Ccom barra")]
	if p == nil || p[3] != "r/rrwsr-xr-x" || p[6] != "5" || p[7] != strconv.FormatInt(quando.Unix(), 10) || p[8] != strconv.FormatInt(quando.Unix()-3600, 10) || p[2] == "0" {
		t.Errorf("linha do programa: %v", p)
	}
	if c, _ := strconv.ParseInt(p[10], 10, 64); c != 0 && time.Since(time.Unix(c, 0)) > time.Hour {
		t.Errorf("data de criação fora do esperado: %v", p[10])
	}
	if l := linhas[filepath.Join(real, "a", "atalho")+" -> /etc/passwd"]; l == nil || l[3] != "l/lrwxrwxrwx" {
		t.Errorf("atalho simbólico: %v", l)
	}
	if l := linhas[filepath.Join(real, "a", "b")]; l == nil || l[3] != "d/drwxr-xr-x" {
		t.Errorf("diretório: %v", l)
	}
	// profundidade 2: lista a/b, mas não desce em a/b/c.
	if linhas[filepath.Join(real, "a", "b", "c")] != nil || linhas[filepath.Join(real, "a", "b", "c", "fundo")] != nil {
		t.Error("passou da profundidade pedida")
	}
}
