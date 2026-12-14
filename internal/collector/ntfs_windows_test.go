//go:build windows

package collector

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestNTFSVolumeReal lê o volume do sistema em modo bruto (exige administrador,
// como na CI) e confere com o que a API do Windows devolve.
func TestNTFSVolumeReal(t *testing.T) {
	ra, cl, _, err := abridorPadrao()
	if err != nil {
		t.Skipf("sem acesso bruto ao volume: %v", err)
	}
	defer cl.Close()
	v, err := abrirNTFS(ra)
	if err != nil {
		t.Fatal(err)
	}

	// Hive bloqueado pelo Windows: só a leitura bruta consegue.
	achados, err := v.encontrar(`\Windows\System32\config\SYSTEM`)
	if err != nil || len(achados) != 1 {
		t.Fatalf("SYSTEM: %v %v", err, achados)
	}
	var buf bytes.Buffer
	if _, err := v.copiar(context.Background(), achados[0], &buf, false); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(buf.Bytes(), []byte("regf")) {
		t.Fatalf("SYSTEM lido em modo bruto não começa com regf (%d bytes)", buf.Len())
	}

	// Arquivo comum: o conteúdo lido em modo bruto deve ser idêntico ao da API.
	dir, err := os.MkdirTemp(os.Getenv("SystemDrive")+`\`, "pentefino-ntfs-")
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(dir)
	dados := make([]byte, 3<<20+123)
	_, _ = rand.Read(dados)
	p := filepath.Join(dir, "amostra.bin")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write(dados)
	_ = f.Sync()
	f.Close()
	rel := strings.TrimPrefix(p, os.Getenv("SystemDrive"))
	var ultimo string
	for tent := 0; tent < 20; tent++ {
		// O volume é aberto de novo a cada tentativa: o cache do Windows pode
		// demorar a gravar no disco o índice do diretório novo.
		ra2, cl2, _, _ := abridorPadrao()
		v2, err := abrirNTFS(ra2)
		if err == nil {
			if a, err := v2.encontrar(rel); err == nil && len(a) == 1 {
				var b bytes.Buffer
				if _, err := v2.copiar(context.Background(), a[0], &b, false); err == nil && bytes.Equal(b.Bytes(), dados) {
					cl2.Close()
					return
				}
				ultimo = "conteúdo diferente"
			} else {
				ultimo = "arquivo ainda não aparece no índice"
			}
		}
		cl2.Close()
		time.Sleep(time.Second)
	}
	t.Fatalf("%s: %s", rel, ultimo)
}
