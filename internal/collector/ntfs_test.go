package collector

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestDecodificarRuns(t *testing.T) {
	// 0x21: 1 byte de tamanho, 2 de deslocamento. Segundo run com deslocamento negativo.
	runs, err := decodificarRuns([]byte{0x21, 0x10, 0x00, 0x01, 0x21, 0x08, 0x00, 0xFF, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 2 || runs[0] != (trecho{256, 16}) || runs[1] != (trecho{0, 8}) {
		t.Fatalf("runs = %+v", runs)
	}
}

// TestExtrairMFTImagem cria um volume NTFS real com mkntfs (ntfs-3g), se disponível,
// e compara a $MFT extraída com a lida pelo ntfscat.
func TestExtrairMFTImagem(t *testing.T) {
	if _, err := exec.LookPath("mkntfs"); err != nil {
		t.Skip("mkntfs não disponível")
	}
	if _, err := exec.LookPath("ntfscat"); err != nil {
		t.Skip("ntfscat não disponível")
	}
	img := filepath.Join(t.TempDir(), "vol.img")
	f, _ := os.Create(img)
	f.Truncate(64 << 20)
	f.Close()
	if out, err := exec.Command("mkntfs", "-F", "-f", "-q", img).CombinedOutput(); err != nil {
		t.Skipf("mkntfs falhou: %v %s", err, out)
	}
	esperado, err := exec.Command("ntfscat", "-i", "0", img).Output()
	if err != nil {
		t.Skipf("ntfscat falhou: %v", err)
	}
	vf, _ := os.Open(img)
	defer vf.Close()
	var buf bytes.Buffer
	if err := extrairMFT(context.Background(), vf, &buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(buf.Bytes(), []byte("FILE")) {
		t.Fatal("MFT sem assinatura FILE")
	}
	// A cópia é bruta (como no disco); o ntfscat devolve os registros com as
	// correções de setor (fixups) aplicadas. Aplica-as antes de comparar.
	bruto := append([]byte(nil), buf.Bytes()...)
	for off := 0; off+1024 <= len(bruto); off += 1024 {
		if bytes.HasPrefix(bruto[off:], []byte("FILE")) {
			aplicarFixups(bruto[off:off+1024], 512)
		}
	}
	if !bytes.Equal(bruto, esperado) {
		t.Fatalf("MFT extraída (%d bytes) difere da do ntfscat (%d bytes)", buf.Len(), len(esperado))
	}
}

// leitorExigente imita o volume bruto do Windows: recusa leituras desalinhadas.
type leitorExigente struct{ b []byte }

func (l leitorExigente) ReadAt(p []byte, off int64) (int, error) {
	if off%4096 != 0 || len(p)%4096 != 0 {
		return 0, errors.New("o parâmetro está incorreto")
	}
	return bytes.NewReader(l.b).ReadAt(p, off)
}

func TestNTFSLeiturasAlinhadas(t *testing.T) {
	img, esperado := imagemFragmentada(t)
	b := make([]byte, img.Len())
	_, _ = img.ReadAt(b, 0)
	v, err := abrirNTFS(leitorExigente{b})
	if err != nil {
		t.Fatal(err)
	}
	a, err := v.encontrar(`\Windows\System32\config\SYSTEM`)
	if err != nil || len(a) != 1 {
		t.Fatal(err, a)
	}
	var buf bytes.Buffer
	if _, err := v.copiar(context.Background(), a[0], &buf, false); err != nil {
		t.Fatal(err)
	}
	if hexSHA(buf.Bytes()) != esperado[`\Windows\System32\config\SYSTEM`] {
		t.Fatal("conteúdo diferente com leituras alinhadas")
	}
}
