package sqlite

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func gz(t testing.TB, nome string) []byte {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", nome+".gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// valor usa a mesma notação de testdata/gerar.py.
func valor(v any) string {
	switch x := v.(type) {
	case nil:
		return "n"
	case int64:
		return fmt.Sprintf("i:%d", x)
	case float64:
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], math.Float64bits(x))
		return "f:" + hex.EncodeToString(b[:])
	case []byte:
		return "b:" + hex.EncodeToString(x)
	case string:
		return "t:" + x
	}
	return "?"
}

type esperado map[string]map[string][]json.RawMessage

func carregarEsperado(t testing.TB) esperado {
	var e esperado
	if err := json.Unmarshal(gz(t, "esperado.json"), &e); err != nil {
		t.Fatal(err)
	}
	return e
}

// Cada banco de teste é lido pelo leitor próprio e comparado, linha a linha e
// valor a valor, com o que o SQLite devolveu (testdata/esperado.json.gz).
func TestConfereComOSQLite(t *testing.T) {
	esp := carregarEsperado(t)
	for _, nome := range []string{"basico.db", "pagina512.db", "pagina65536.db", "utf16.db", "wal.db"} {
		dados := gz(t, nome)
		var wal []byte
		if nome == "wal.db" {
			wal = gz(t, "wal.db-wal")
		}
		b, err := Abrir(bytes.NewReader(dados), int64(len(dados)), wal)
		if err != nil {
			t.Errorf("%s: %v", nome, err)
			continue
		}
		if len(b.Tabelas()) != len(esp[nome]) {
			t.Errorf("%s: %d tabelas; esperado %d", nome, len(b.Tabelas()), len(esp[nome]))
		}
		for tabela, linhas := range esp[nome] {
			i, erros := 0, 0
			err := b.Linhas(tabela, func(rowid int64, linha map[string]any) error {
				if i >= len(linhas) {
					i++
					return nil
				}
				var par []json.RawMessage
				var id int64
				var cols map[string]string
				_ = json.Unmarshal(linhas[i], &par)
				_ = json.Unmarshal(par[0], &id)
				_ = json.Unmarshal(par[1], &cols)
				i++
				if id != rowid || len(cols) != len(linha) {
					if erros++; erros < 4 {
						t.Errorf("%s.%s linha %d: rowid %d com %d colunas; esperado rowid %d com %d", nome, tabela, i, rowid, len(linha), id, len(cols))
					}
					return nil
				}
				for c, v := range cols {
					if got := valor(linha[c]); got != v {
						if erros++; erros < 4 {
							t.Errorf("%s.%s rowid %d coluna %q: %.80q; esperado %.80q", nome, tabela, rowid, c, got, v)
						}
					}
				}
				return nil
			})
			if err != nil {
				t.Errorf("%s.%s: %v", nome, tabela, err)
			}
			if i != len(linhas) {
				t.Errorf("%s.%s: %d linhas; esperado %d", nome, tabela, i, len(linhas))
			}
		}
	}
}

func TestSemOWalFaltamLinhas(t *testing.T) {
	dados := gz(t, "wal.db")
	conta := func(wal []byte) (n int, sete string, quadros int) {
		b, err := Abrir(bytes.NewReader(dados), int64(len(dados)), wal)
		if err != nil {
			t.Fatal(err)
		}
		_ = b.Linhas("downloads", func(id int64, l map[string]any) error {
			n++
			if id == 7 {
				sete, _ = l["destino"].(string)
			}
			return nil
		})
		return n, sete, b.QuadrosWAL
	}
	if n, sete, _ := conta(nil); n != 200 || sete != `C:\Users\ana\Downloads\arquivo7.zip` {
		t.Errorf("sem o -wal: %d linhas, linha 7 = %q", n, sete)
	}
	wal := gz(t, "wal.db-wal")
	if n, sete, q := conta(wal); n != 400 || sete != "alterado só no wal" || q == 0 {
		t.Errorf("com o -wal: %d linhas, linha 7 = %q, %d quadros", n, sete, q)
	}
	// Um -wal com a soma de verificação estragada no primeiro quadro não é aplicado.
	ruim := append([]byte(nil), wal...)
	ruim[32+24+100] ^= 0xFF
	if n, _, q := conta(ruim); n != 200 || q != 0 {
		t.Errorf("-wal corrompido: %d linhas e %d quadros; esperado 200 e 0", n, q)
	}
}

// Banco real do Windows 11 (DFIR Artifact Museum): o arquivo principal ainda
// está vazio e a tabela só existe no -wal.
func TestBancoRealComWal(t *testing.T) {
	dados := gz(t, "Windows-usn.db")
	sem, err := Abrir(bytes.NewReader(dados), int64(len(dados)), nil)
	if err != nil {
		t.Fatal(err)
	}
	com, err := Abrir(bytes.NewReader(dados), int64(len(dados)), gz(t, "Windows-usn.db-wal"))
	if err != nil {
		t.Fatal(err)
	}
	tab, ok := com.Tabelas()["changetracking"]
	if len(sem.Tabelas()) != 0 || !ok || com.QuadrosWAL == 0 {
		t.Fatalf("sem -wal: %d tabelas; com -wal: %v, %d quadros", len(sem.Tabelas()), com.Tabelas(), com.QuadrosWAL)
	}
	if len(tab.Colunas) != 9 || tab.Colunas[0].Nome != "Client" || tab.Colunas[8].Nome != "RangeInformation" {
		t.Errorf("colunas inesperadas: %+v", tab.Colunas)
	}
	// Tabela WITHOUT ROWID fica numa árvore de índice, que este leitor não percorre.
	if err := com.Linhas("ChangeTracking", func(int64, map[string]any) error { return nil }); err == nil {
		t.Error("esperava erro ao percorrer tabela WITHOUT ROWID")
	}
}

func TestColunas(t *testing.T) {
	cs := colunas(`CREATE TABLE "t x" (id INTEGER PRIMARY KEY AUTOINCREMENT, [nome com espaço] TEXT DEFAULT 'a,b)', "outra" NUMERIC(10,2), ` +
		"`quarta` BLOB, PRIMARY KEY (id), FOREIGN KEY(outra) REFERENCES z(a,b), CHECK (id > 0))")
	var nomes []string
	for _, c := range cs {
		nomes = append(nomes, c.Nome)
	}
	if fmt.Sprint(nomes) != "[id nome com espaço outra quarta]" || !cs[0].ChaveRowid || cs[1].ChaveRowid {
		t.Errorf("colunas: %+v", cs)
	}
}

func FuzzAbrir(f *testing.F) {
	f.Add(gz(f, "pagina512.db")[:8192], []byte(nil))
	f.Add(gz(f, "wal.db"), gz(f, "wal.db-wal"))
	f.Add(gz(f, "Windows-usn.db"), gz(f, "Windows-usn.db-wal"))
	f.Fuzz(func(t *testing.T, dados, wal []byte) {
		b, err := Abrir(bytes.NewReader(dados), int64(len(dados)), wal)
		if err != nil {
			return
		}
		for nome := range b.Tabelas() {
			n := 0
			_ = b.Linhas(nome, func(int64, map[string]any) error {
				if n++; n > 100000 {
					return io.EOF
				}
				return nil
			})
		}
	})
}
