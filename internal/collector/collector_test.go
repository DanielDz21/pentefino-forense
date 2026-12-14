package collector

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

func TestArtifactTables(t *testing.T) {
	for _, goos := range []string{"linux", "windows"} {
		arts := ForOS(goos)
		if len(arts) < 20 {
			t.Fatalf("%s: poucos artefatos (%d)", goos, len(arts))
		}
		ids, outs := map[string]bool{}, map[string]bool{}
		last := 0
		for _, a := range arts {
			if ids[a.ID] {
				t.Errorf("%s: ID duplicado %s", goos, a.ID)
			}
			ids[a.ID] = true
			kinds := 0
			for _, k := range []bool{len(a.Cmd) > 0, len(a.Paths) > 0, a.Func != nil, len(a.Export) > 0, len(a.Shadow) > 0, len(a.NTFS) > 0} {
				if k {
					kinds++
				}
			}
			if kinds != 1 {
				t.Errorf("%s/%s: deve ter exatamente um tipo de coleta, tem %d", goos, a.ID, kinds)
			}
			if len(a.Paths) == 0 && len(a.Shadow) == 0 && len(a.NTFS) == 0 {
				if a.Output == "" {
					t.Errorf("%s/%s: sem Output", goos, a.ID)
				}
				if outs[a.Output] {
					t.Errorf("%s/%s: Output duplicado %s", goos, a.ID, a.Output)
				}
				outs[a.Output] = true
			}
			if a.Order < last {
				t.Errorf("%s: fora da ordem de volatilidade em %s", goos, a.ID)
			}
			last = a.Order
		}
	}
}

func TestParseHexAddr(t *testing.T) {
	cases := map[string][2]string{
		"0100007F:0016":                         {"127.0.0.1", "22"},
		"00000000:07E8":                         {"0.0.0.0", "2024"},
		"00000000000000000000000001000000:0050": {"::1", "80"},
	}
	for in, want := range cases {
		ip, port := parseHexAddr(in)
		if ip != want[0] || port != want[1] {
			t.Errorf("%s => %s:%s, esperado %s:%s", in, ip, port, want[0], want[1])
		}
	}
}

func TestPath2Rel(t *testing.T) {
	if got := path2rel("/etc/passwd"); got != "arquivos/etc/passwd" {
		t.Error(got)
	}
}

type nopLog struct{}

func (nopLog) Printf(string, ...any) {}

func TestRunnerRecordsEveryKind(t *testing.T) {
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "a.log"), []byte("linha 1\n"), 0o644)
	os.WriteFile(filepath.Join(src, "grande.bin"), make([]byte, 2048), 0o644)
	out := t.TempDir()
	m := &evidence.Manifest{}
	r := &Runner{Dir: out, Manifest: m, Log: nopLog{}, Env: Env{Profile: Rapido, MaxFileSize: 1024}}
	arts := []Artifact{
		{ID: "func", Order: 10, Output: "x/func.txt", Func: func(_ context.Context, _ Env, w io.Writer) error {
			_, err := fmt.Fprint(w, "ola")
			return err
		}},
		{ID: "copia", Order: 20, Paths: []string{filepath.Join(src, "*")}},
		{ID: "inexistente", Order: 30, Cmd: []string{"binario-que-nao-existe-xyz"}, Output: "y.txt"},
		{ID: "completo", Order: 40, Profile: Completo, Cmd: []string{"true"}, Output: "z.txt"},
		{ID: "admin", Order: 50, NeedsAdmin: true, Cmd: []string{"true"}, Output: "w.txt"},
	}
	r.Run(context.Background(), arts)
	st := map[string]string{}
	for _, e := range m.Sorted() {
		st[e.ArtifactID+":"+filepath.Base(e.Source)] = e.Status
	}
	want := map[string]string{
		"func:coletor nativo: func":              evidence.StatusOK,
		"copia:a.log":                            evidence.StatusOK,
		"copia:grande.bin":                       evidence.StatusIgnorado,
		"inexistente:binario-que-nao-existe-xyz": evidence.StatusIndisponivel,
		"completo:.":                             evidence.StatusIgnorado,
		"admin:.":                                evidence.StatusIgnorado,
	}
	for k, v := range want {
		if st[k] != v {
			t.Errorf("%s: status %q, esperado %q (todos: %v)", k, st[k], v, st)
		}
	}
	if err := m.Write(out); err != nil {
		t.Fatal(err)
	}
	res, err := evidence.Verify(out)
	if err != nil || !res.OK() || res.Checked != 2 {
		t.Fatalf("verificação: %v %+v", err, res)
	}
}

func TestEncodedPowerShellRoundTrip(t *testing.T) {
	script := `"===== $c ====="; Get-Item 'HKLM:\\Software' | Out-String`
	got := describeCmd(ps(script))
	if !strings.HasSuffix(got, script) {
		t.Fatalf("script não sobreviveu à codificação: %s", got)
	}
}

func TestRunnerLimites(t *testing.T) {
	src := t.TempDir()
	for _, n := range []string{"a.bin", "b.bin", "c.bin"} {
		os.WriteFile(filepath.Join(src, n), make([]byte, 600), 0o644)
	}
	os.WriteFile(filepath.Join(src, "grande.dat"), make([]byte, 3<<20), 0o644)
	out := t.TempDir()
	m := &evidence.Manifest{}
	r := &Runner{Dir: out, Manifest: m, Log: nopLog{}, MaxTotal: 1500,
		Env: Env{Profile: Rapido, MaxFileSize: 1 << 20}}
	r.Run(context.Background(), []Artifact{
		{ID: "grande", Order: 10, MaxFileSize: 4 << 20, Paths: []string{filepath.Join(src, "grande.dat")}},
		{ID: "copia", Order: 20, Paths: []string{filepath.Join(src, "*.bin")}},
	})
	st := map[string]evidence.Entry{}
	for _, e := range m.Sorted() {
		st[e.ArtifactID+":"+filepath.Base(e.Source)] = e
	}
	// grande.dat passa pelo limite próprio do artefato, mas estoura o total.
	if e := st["grande:grande.dat"]; e.Status != evidence.StatusIgnorado || !strings.Contains(e.Error, "limite total") {
		t.Errorf("grande.dat: %+v", e)
	}
	ok := 0
	for _, n := range []string{"a.bin", "b.bin", "c.bin"} {
		e := st["copia:"+n]
		if e.Status == evidence.StatusOK {
			ok++
		} else if !strings.Contains(e.Error, "limite total") {
			t.Errorf("%s: %+v", n, e)
		}
	}
	if ok != 2 {
		t.Errorf("esperava 2 arquivos dentro do limite de 1500 bytes, vieram %d", ok)
	}
}

func TestExpandPercent(t *testing.T) {
	t.Setenv("PENTEFINO_X", "%PENTEFINO_X%")
	t.Setenv("SystemDrive", "C:")
	if got := expandPercent(`%SystemDrive%\$Extend\$UsnJrnl:$J %PENTEFINO_X% 50%`); got != `C:\$Extend\$UsnJrnl:$J %PENTEFINO_X% 50%` {
		t.Fatal(got)
	}
}
