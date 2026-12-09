package evidence

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sample(t *testing.T) (string, *Manifest) {
	dir := filepath.Join(t.TempDir(), "HOST_CASO_20270101T000000Z")
	os.MkdirAll(filepath.Join(dir, "rede"), 0o755)
	content := []byte("conexao suspeita\n")
	os.WriteFile(filepath.Join(dir, "rede", "x.txt"), content, 0o644)
	sum, n, _ := HashFile(filepath.Join(dir, "rede", "x.txt"))
	m := &Manifest{CaseID: "CASO", Hostname: "HOST", Started: time.Now().UTC(), Finished: time.Now().UTC()}
	m.Add(Entry{ArtifactID: "rede.x", File: "rede/x.txt", SHA256: sum, Size: n, Status: StatusOK})
	if err := m.Write(dir); err != nil {
		t.Fatal(err)
	}
	return dir, m
}

func TestVerifyDetectsTampering(t *testing.T) {
	dir, _ := sample(t)
	if res, err := Verify(dir); err != nil || !res.OK() {
		t.Fatalf("coleta íntegra reprovada: %v %+v", err, res.Problems)
	}
	os.WriteFile(filepath.Join(dir, "rede", "x.txt"), []byte("adulterado\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "intruso.txt"), []byte("x"), 0o644)
	res, err := Verify(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Problems) != 2 {
		t.Fatalf("esperava 2 divergências, obtive %+v", res.Problems)
	}
}

func TestZipAndVerify(t *testing.T) {
	dir, m := sample(t)
	if err := WriteCustody(dir, m, "abc"); err != nil {
		t.Fatal(err)
	}
	zp, sum, err := Zip(dir)
	if err != nil {
		t.Fatal(err)
	}
	side, _ := os.ReadFile(zp + ".sha256")
	if !strings.HasPrefix(string(side), sum) {
		t.Fatalf("sidecar não confere: %s", side)
	}
	if got, _, _ := HashFile(zp); got != sum {
		t.Fatal("hash do zip difere do calculado durante a gravação")
	}
	res, err := Verify(zp)
	if err != nil || !res.OK() || res.Checked != 1 {
		t.Fatalf("verificação do zip: %v %+v", err, res)
	}
}

func TestSumsCompatibleWithSha256sum(t *testing.T) {
	dir, m := sample(t)
	b, _ := os.ReadFile(filepath.Join(dir, SumsFile))
	want := m.Entries[0].SHA256 + "  rede/x.txt\n"
	if string(b) != want {
		t.Fatalf("SHA256SUMS = %q, esperado %q", b, want)
	}
}
