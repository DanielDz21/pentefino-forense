package evtx

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var atualizar = flag.Bool("atualizar", false, "regrava os arquivos .json esperados")

func amostra(t testing.TB, nome string) []byte {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", nome+".evtx.gz"))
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

func TestReferencia(t *testing.T) {
	casos := map[string]Estatisticas{
		"new-user-security":             {Chunks: 1, Registros: 4},
		"Application_no_crc32":          {Chunks: 1, Registros: 17},
		"post-Security":                 {Chunks: 2, Registros: 126},
		"sample_with_a_bad_chunk_magic": {Chunks: 4, Registros: 270},
	}
	for nome, esperado := range casos {
		t.Run(nome, func(t *testing.T) {
			b := amostra(t, nome)
			var out bytes.Buffer
			enc := json.NewEncoder(&out)
			st, err := Ler(bytes.NewReader(b), int64(len(b)), func(e Evento) error { return enc.Encode(e) })
			if err != nil {
				t.Fatal(err)
			}
			if st != esperado {
				t.Errorf("estatísticas %+v, esperado %+v", st, esperado)
			}
			arq := filepath.Join("testdata", nome+".json")
			if *atualizar {
				if err := os.WriteFile(arq, out.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(arq)
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Split(strings.TrimSpace(out.String()), "\n")
			exp := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(want), "\r\n", "\n")), "\n")
			if len(got) != len(exp) {
				t.Fatalf("%d eventos, esperado %d", len(got), len(exp))
			}
			for i := range got {
				if got[i] != exp[i] {
					t.Fatalf("evento %d difere:\n obtido:   %s\n esperado: %s", i, got[i], exp[i])
				}
			}
		})
	}
}

func TestCamposConhecidos(t *testing.T) {
	b := amostra(t, "new-user-security")
	var evs []Evento
	if _, err := Ler(bytes.NewReader(b), int64(len(b)), func(e Evento) error { evs = append(evs, e); return nil }); err != nil {
		t.Fatal(err)
	}
	var criado *Evento
	for i := range evs {
		if evs[i].EventID == 4720 {
			criado = &evs[i]
		}
	}
	if criado == nil {
		t.Fatal("evento 4720 (conta criada) não encontrado")
	}
	if criado.Canal != "Security" || criado.Provedor != "Microsoft-Windows-Security-Auditing" {
		t.Errorf("canal/provedor: %q %q", criado.Canal, criado.Provedor)
	}
	if criado.Dados["TargetUserName"] == "" || !strings.HasPrefix(criado.Dados["TargetSid"], "S-1-5-21-") {
		t.Errorf("dados de EventData incompletos: %v", criado.Dados)
	}
	if criado.Horario.Year() != 2013 {
		t.Errorf("horário %v", criado.Horario)
	}
}

func TestNaoEvtx(t *testing.T) {
	b := []byte("isto não é um evtx, mas tem mais de oito bytes")
	if _, err := Ler(bytes.NewReader(b), int64(len(b)), func(Evento) error { return nil }); err == nil {
		t.Fatal("esperava erro de assinatura")
	}
}

// FuzzChunk sobrescreve a área de registros de um chunk real com bytes
// arbitrários: a leitura pode descartar registros, mas nunca pode entrar em
// pânico nem travar.
func FuzzChunk(f *testing.F) {
	b := amostra(f, "new-user-security")
	base := b[:tamCabecalho+tamChunk]
	f.Add(base[tamCabecalho+0x200:tamCabecalho+0x200+2048], uint16(0))
	f.Add(base[tamCabecalho+0x200+2048:tamCabecalho+0x200+4096], uint16(2048))
	f.Fuzz(func(t *testing.T, dados []byte, desloc uint16) {
		if len(dados) > 8192 {
			return
		}
		arq := append([]byte(nil), base...)
		copy(arq[tamCabecalho+0x200+int(desloc)%(tamChunk-0x200):], dados)
		Ler(bytes.NewReader(arq), int64(len(arq)), func(Evento) error { return nil })
	})
}
