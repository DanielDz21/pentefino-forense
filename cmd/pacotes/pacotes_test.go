package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// pastaDeTeste monta uma pasta como a que o build.sh deixa, com binários de mentira.
func pastaDeTeste(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	for _, n := range []string{"pentefino_windows_amd64.exe", "pentefino_windows_arm64.exe", "pentefino_linux_amd64", "pentefino_linux_arm64"} {
		if err := os.WriteFile(filepath.Join(d, n), []byte("binário de teste "+n+strings.Repeat("x", 4097)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func lerPasta(t *testing.T, d string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	es, err := os.ReadDir(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		b, err := os.ReadFile(filepath.Join(d, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = b
	}
	return out
}

func TestVersaoDePacote(t *testing.T) {
	for v, quer := range map[string][2]string{"v1.0.0": {"1.0.0", ""}, "1.2.3": {"1.2.3", ""}, "v1.0.0-rc.1": {"1.0.0", "rc.1"}, "dev": {"0.0.0", "dev"}, "v0.5.0-3-gabc1234": {"0.0.0", "v0.5.0.3.gabc1234"}} {
		n, p := versaoDePacote(v)
		if n != quer[0] || p != quer[1] {
			t.Errorf("%s: %q %q", v, n, p)
		}
	}
	if versaoDeb("1.0.0", "rc.1") != "1.0.0~rc.1" || lancamentoRPM("rc.1") != "0.rc.1" || lancamentoRPM("") != "1" {
		t.Error("pré-release tem de ordenar antes da versão final")
	}
}

// Duas gerações dão arquivos idênticos, e nenhum sai em subpasta.
func TestPacotesReproduziveis(t *testing.T) {
	a, b := pastaDeTeste(t), pastaDeTeste(t)
	for _, d := range []string{a, b} {
		if err := gerar("v1.2.3", d, filepath.Join("..", "..")); err != nil {
			t.Fatal(err)
		}
	}
	pa, pb := lerPasta(t, a), lerPasta(t, b)
	if len(pa) != 4+6+5 {
		t.Errorf("esperava 15 arquivos na pasta, há %d", len(pa))
	}
	for n, x := range pa {
		if !bytes.Equal(x, pb[n]) {
			t.Errorf("%s difere entre duas gerações", n)
		}
	}
}

func lerTarGz(t *testing.T, b []byte) map[string]*tar.Header {
	t.Helper()
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*tar.Header{}
	tr := tar.NewReader(z)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name] = h
	}
}

func TestDeb(t *testing.T) {
	d := pastaDeTeste(t)
	if err := gerar("v1.2.3", d, filepath.Join("..", "..")); err != nil {
		t.Fatal(err)
	}
	deb := lerPasta(t, d)["pentefino-forense_1.2.3_arm64.deb"]
	if !bytes.HasPrefix(deb, []byte("!<arch>\n")) {
		t.Fatal("não é um arquivo ar")
	}
	membros := map[string][]byte{}
	for p := 8; p+60 <= len(deb); {
		nome := strings.TrimSpace(string(deb[p : p+16]))
		var n int
		for _, c := range strings.TrimSpace(string(deb[p+48 : p+58])) {
			n = n*10 + int(c-'0')
		}
		membros[nome] = deb[p+60 : p+60+n]
		p += 60 + n + n%2
	}
	if string(membros["debian-binary"]) != "2.0\n" || len(membros) != 3 {
		t.Fatalf("membros: %d", len(membros))
	}
	dados := lerTarGz(t, membros["data.tar.gz"])
	if h := dados["./usr/bin/pentefino"]; h == nil || h.Mode != 0o755 || h.Uname != "root" || h.ModTime.Unix() != dataFixa {
		t.Errorf("binário no pacote: %+v", h)
	}
	if dados["./usr/share/doc/pentefino-forense/LICENSE"] == nil || dados["./usr/share/doc/pentefino-forense/NOTICE"] == nil {
		t.Error("faltam a licença e o NOTICE")
	}
	if lerTarGz(t, membros["control.tar.gz"])["./control"] == nil {
		t.Error("falta o arquivo de controle")
	}
	if _, err := exec.LookPath("dpkg-deb"); err == nil {
		out, err := exec.Command("dpkg-deb", "-f", filepath.Join(d, "pentefino-forense_1.2.3_arm64.deb"), "Package", "Version", "Architecture").CombinedOutput()
		if err != nil || !strings.Contains(string(out), "Version: 1.2.3") || !strings.Contains(string(out), "Architecture: arm64") {
			t.Errorf("dpkg-deb: %v %s", err, out)
		}
	}
}

// O cabeçalho do RPM confere com os resumos guardados na assinatura; se o
// rpm estiver instalado, ele também tem de aceitar o pacote.
func TestRPM(t *testing.T) {
	d := pastaDeTeste(t)
	if err := gerar("v1.2.3-rc.1", d, filepath.Join("..", "..")); err != nil {
		t.Fatal(err)
	}
	nome := "pentefino-forense-1.2.3-0.rc.1.x86_64.rpm"
	rpm := lerPasta(t, d)[nome]
	if len(rpm) < 200 || !bytes.Equal(rpm[:4], []byte{0xed, 0xab, 0xee, 0xdb}) {
		t.Fatal("guia do RPM")
	}
	tamanho := func(p int) int {
		if !bytes.Equal(rpm[p:p+3], []byte{0x8e, 0xad, 0xe8}) {
			t.Fatalf("cabeçalho em %d", p)
		}
		return 16 + 16*int(binary.BigEndian.Uint32(rpm[p+8:])) + int(binary.BigEndian.Uint32(rpm[p+12:]))
	}
	ass := tamanho(96)
	ini := 96 + (ass+7)/8*8
	cab := rpm[ini : ini+tamanho(ini)]
	h := sha256.Sum256(cab)
	if !bytes.Contains(rpm[96:96+ass], []byte(hex.EncodeToString(h[:]))) {
		t.Error("o SHA-256 do cabeçalho não está na assinatura")
	}
	z, err := gzip.NewReader(bytes.NewReader(rpm[ini+len(cab):]))
	if err != nil {
		t.Fatal(err)
	}
	carga, _ := io.ReadAll(z)
	if !bytes.HasPrefix(carga, []byte("070701")) || !bytes.Contains(carga, []byte("./usr/bin/pentefino\x00")) || !bytes.Contains(carga, []byte("TRAILER!!!")) {
		t.Error("carga cpio")
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		out, err := exec.Command("rpm", "-qp", "--qf", "%{NAME} %{VERSION} %{RELEASE} %{ARCH}", filepath.Join(d, nome)).CombinedOutput()
		if err != nil || string(out) != "pentefino-forense 1.2.3 0.rc.1 x86_64" {
			t.Errorf("rpm -qp: %v %s", err, out)
		}
	}
}

func TestImagem(t *testing.T) {
	d := pastaDeTeste(t)
	if err := gerar("v1.2.3", d, filepath.Join("..", "..")); err != nil {
		t.Fatal(err)
	}
	blobs := map[string][]byte{}
	tr := tar.NewReader(bytes.NewReader(lerPasta(t, d)["pentefino-central_v1.2.3_linux_amd64.oci.tar"]))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		blobs[h.Name] = b
	}
	type desc struct {
		Digest string `json:"digest"`
		Size   int    `json:"size"`
	}
	pegar := func(x desc) []byte {
		b := blobs["blobs/sha256/"+strings.TrimPrefix(x.Digest, "sha256:")]
		h := sha256.Sum256(b)
		if len(b) != x.Size || "sha256:"+hex.EncodeToString(h[:]) != x.Digest {
			t.Fatalf("blob %s não confere", x.Digest)
		}
		return b
	}
	var indice struct{ Manifests []desc }
	var man struct {
		Config desc
		Layers []desc
	}
	var cfg struct {
		Architecture string
		Config       struct {
			User       string
			Entrypoint []string
		}
		Rootfs struct {
			DiffIDs []string `json:"diff_ids"`
		}
	}
	if json.Unmarshal(blobs["index.json"], &indice) != nil || len(indice.Manifests) != 1 {
		t.Fatal("index.json")
	}
	if json.Unmarshal(pegar(indice.Manifests[0]), &man) != nil || len(man.Layers) != 1 {
		t.Fatal("manifesto")
	}
	if json.Unmarshal(pegar(man.Config), &cfg) != nil || cfg.Architecture != "amd64" || cfg.Config.User != "65532:65532" || strings.Join(cfg.Config.Entrypoint, " ") != "/usr/bin/pentefino central" {
		t.Errorf("configuração: %+v", cfg)
	}
	z, err := gzip.NewReader(bytes.NewReader(pegar(man.Layers[0])))
	if err != nil {
		t.Fatal(err)
	}
	camada, _ := io.ReadAll(z)
	h := sha256.Sum256(camada)
	if len(cfg.Rootfs.DiffIDs) != 1 || cfg.Rootfs.DiffIDs[0] != "sha256:"+hex.EncodeToString(h[:]) {
		t.Error("diff_id da camada não confere")
	}
}

func TestManifestos(t *testing.T) {
	d := pastaDeTeste(t)
	if err := gerar("v1.2.3", d, filepath.Join("..", "..")); err != nil {
		t.Fatal(err)
	}
	p := lerPasta(t, d)
	hWin := sha256.Sum256(p["pentefino_windows_amd64.exe"])
	hLnx := sha256.Sum256(p["pentefino_linux_arm64"])
	var inst struct {
		PackageVersion string `yaml:"PackageVersion"`
		Installers     []struct {
			Architecture    string `yaml:"Architecture"`
			InstallerURL    string `yaml:"InstallerUrl"`
			InstallerSha256 string `yaml:"InstallerSha256"`
		} `yaml:"Installers"`
	}
	if err := yaml.Unmarshal(p["DanielDz21.PentefinoForense.installer.yaml"], &inst); err != nil || len(inst.Installers) != 2 || inst.PackageVersion != "1.2.3" {
		t.Fatalf("winget: %v %+v", err, inst)
	}
	if i := inst.Installers[0]; i.InstallerSha256 != strings.ToUpper(hex.EncodeToString(hWin[:])) || !strings.HasSuffix(i.InstallerURL, "/releases/download/v1.2.3/pentefino_windows_amd64.exe") {
		t.Errorf("winget x64: %+v", i)
	}
	for _, n := range []string{"DanielDz21.PentefinoForense.yaml", "DanielDz21.PentefinoForense.locale.pt-BR.yaml"} {
		var x map[string]any
		if err := yaml.Unmarshal(p[n], &x); err != nil || x["PackageIdentifier"] != "DanielDz21.PentefinoForense" {
			t.Errorf("%s: %v", n, err)
		}
	}
	var scoop struct {
		Version      string
		Architecture map[string]struct{ URL, Hash string }
	}
	if err := json.Unmarshal(p["scoop_pentefino.json"], &scoop); err != nil || scoop.Version != "1.2.3" || scoop.Architecture["64bit"].Hash != hex.EncodeToString(hWin[:]) {
		t.Errorf("scoop: %v %+v", err, scoop)
	}
	if rb := string(p["homebrew_pentefino-forense.rb"]); !strings.Contains(rb, hex.EncodeToString(hLnx[:])) || !strings.Contains(rb, "class PentefinoForense < Formula") {
		t.Error("fórmula do Homebrew")
	}
}
