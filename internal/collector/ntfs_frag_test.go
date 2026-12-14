package collector

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

// imagemFragmentada abre o volume de teste gerado por testdata/ntfs/gerar.sh:
// $MFT com $ATTRIBUTE_LIST, diretório com milhares de entradas, nomes com
// espaço e acento, stream alternativo e stream esparso.
func imagemFragmentada(t testing.TB) (*bytes.Reader, map[string]string) {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "ntfs", "fragmentado.img.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(gz); err != nil {
		t.Fatal(err)
	}
	var esperado map[string]string
	b, err := os.ReadFile(filepath.Join("testdata", "ntfs", "esperado.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &esperado); err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(buf.Bytes()), esperado
}

func hexSHA(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestNTFSMFTComAttributeList(t *testing.T) {
	img, esperado := imagemFragmentada(t)
	v, err := abrirNTFS(img)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.mft.runs) < 50 {
		t.Fatalf("a imagem deveria ter a MFT bem fragmentada; tem %d trechos", len(v.mft.runs))
	}
	var buf bytes.Buffer
	if err := extrairMFT(context.Background(), img, &buf); err != nil {
		t.Fatal(err)
	}
	bruto := buf.Bytes()
	for off := 0; off+int(v.tamRegistro) <= len(bruto); off += int(v.tamRegistro) {
		if bytes.HasPrefix(bruto[off:], []byte("FILE")) {
			_ = aplicarFixups(bruto[off:off+int(v.tamRegistro)], v.bytesSetor)
		}
	}
	if got := hexSHA(bruto); got != esperado["$MFT (com correções de setor)"] {
		t.Fatalf("$MFT extraída (%d bytes) difere da lida pelo ntfscat", len(bruto))
	}
}

func TestNTFSEncontrarECopiar(t *testing.T) {
	img, esperado := imagemFragmentada(t)
	v, err := abrirNTFS(img)
	if err != nil {
		t.Fatal(err)
	}
	for caminho, hash := range esperado {
		if caminho[0] != '\\' {
			continue
		}
		achados, err := v.encontrar(caminho)
		if err != nil {
			t.Fatalf("%s: %v", caminho, err)
		}
		if len(achados) != 1 {
			t.Fatalf("%s: esperava 1 resultado, veio %d", caminho, len(achados))
		}
		var buf bytes.Buffer
		if _, err := v.copiar(context.Background(), achados[0], &buf, false); err != nil {
			t.Fatalf("%s: %v", caminho, err)
		}
		if got := hexSHA(buf.Bytes()); got != hash {
			t.Errorf("%s: sha256 %s, esperado %s (%d bytes)", caminho, got, hash, buf.Len())
		}
	}
}

func TestNTFSCoringaEMaiusculas(t *testing.T) {
	img, _ := imagemFragmentada(t)
	v, err := abrirNTFS(img)
	if err != nil {
		t.Fatal(err)
	}
	achados, err := v.encontrar(`\users\*\ntuser.dat`)
	if err != nil {
		t.Fatal(err)
	}
	if len(achados) != 2 {
		t.Fatalf("esperava 2 NTUSER.DAT, vieram %+v", achados)
	}
	achados, err = v.encontrar(`\pequenos\p65??`)
	if err != nil {
		t.Fatal(err)
	}
	if len(achados) != 100 {
		t.Fatalf(`\pequenos\p65?? deveria casar 100 arquivos, casou %d`, len(achados))
	}
	if achados, _ = v.encontrar(`\Users\naoexiste.txt`); len(achados) != 0 {
		t.Fatal("arquivo inexistente encontrado")
	}
}

func TestNTFSPulaEsparsoInicial(t *testing.T) {
	img, esperado := imagemFragmentada(t)
	v, err := abrirNTFS(img)
	if err != nil {
		t.Fatal(err)
	}
	achados, err := v.encontrar(`\Users\diario:$J`)
	if err != nil || len(achados) != 1 {
		t.Fatal(err, achados)
	}
	var buf bytes.Buffer
	omitido, err := v.copiar(context.Background(), achados[0], &buf, true)
	if err != nil {
		t.Fatal(err)
	}
	if omitido != 2<<20 {
		t.Errorf("trecho esparso omitido = %d, esperado %d", omitido, 2<<20)
	}
	if got := hexSHA(buf.Bytes()); got != esperado["$J sem o trecho esparso inicial"] {
		t.Errorf("conteúdo após o trecho esparso difere (%d bytes)", buf.Len())
	}
}

// FuzzNTFS garante que um volume malformado nunca derruba a coleta.
func FuzzNTFS(f *testing.F) {
	img, _ := imagemFragmentada(f)
	inteiro := make([]byte, img.Len())
	_, _ = img.ReadAt(inteiro, 0)
	f.Add(int64(0), []byte{0xFF})
	f.Add(int64(0x30), []byte{0x01, 0x00})
	f.Fuzz(func(t *testing.T, pos int64, lixo []byte) {
		if pos < 0 || len(lixo) == 0 {
			return
		}
		// estraga um trecho da área de metadados (boot + início da MFT)
		b := append([]byte(nil), inteiro[:8<<20]...)
		pos %= int64(len(b))
		copy(b[pos:], lixo)
		v, err := abrirNTFS(bytes.NewReader(b))
		if err != nil {
			return
		}
		achados, err := v.encontrar(`\Users\*\NTUSER.DAT`)
		if err != nil {
			return
		}
		for _, a := range achados {
			_, _ = v.copiar(context.Background(), a, &bytes.Buffer{}, false)
		}
	})
}

type semFechar struct{}

func (semFechar) Close() error { return nil }

func TestRunnerCopiaNTFS(t *testing.T) {
	img, esperado := imagemFragmentada(t)
	out := t.TempDir()
	m := &evidence.Manifest{}
	r := &Runner{Dir: out, Manifest: m, Log: nopLog{}, Env: Env{Profile: Completo, Privileged: true, MaxFileSize: 1 << 30},
		AbrirVolume: func() (io.ReaderAt, io.Closer, string, error) { return img, semFechar{}, "C:", nil }}
	r.Run(context.Background(), []Artifact{
		{ID: "ntfs.hives", Order: 60, NTFS: []string{`\Users\*\NTUSER.DAT`, `\Windows\System32\config\SYSTEM`}},
		{ID: "ntfs.j", Order: 60, NTFS: []string{`\Users\diario:$J`}, SkipLeadingSparse: true},
		{ID: "ntfs.nada", Order: 60, NTFS: []string{`\naoexiste\*`}},
	})
	st := map[string]evidence.Entry{}
	for _, e := range m.Sorted() {
		st[e.ArtifactID+"|"+e.File] = e
	}
	casos := map[string]string{
		"ntfs.hives|arquivos/C/Users/Ana Souza/NTUSER.DAT":     esperado[`\Users\Ana Souza\NTUSER.DAT`],
		"ntfs.hives|arquivos/C/Users/joão/NTUSER.DAT":          esperado[`\Users\joão\NTUSER.DAT`],
		"ntfs.hives|arquivos/C/Windows/System32/config/SYSTEM": esperado[`\Windows\System32\config\SYSTEM`],
		"ntfs.j|arquivos/C/Users/diario%3A$J":                  esperado["$J sem o trecho esparso inicial"],
	}
	for k, hash := range casos {
		e, ok := st[k]
		if !ok || e.Status != evidence.StatusOK || e.SHA256 != hash {
			t.Errorf("%s: %+v", k, e)
		}
	}
	if e := st["ntfs.j|arquivos/C/Users/diario%3A$J"]; !strings.Contains(e.Source, "esparso inicial de 2097152 bytes") {
		t.Errorf("origem não registra o trecho omitido: %s", e.Source)
	}
	if e := st["ntfs.nada|"]; e.Status != evidence.StatusIndisponivel {
		t.Errorf("padrão sem resultado: %+v", e)
	}
	if err := m.Write(out); err != nil {
		t.Fatal(err)
	}
	if res, err := evidence.Verify(out); err != nil || !res.OK() || res.Checked != 4 {
		t.Fatalf("verificação: %v %+v", err, res)
	}
}
