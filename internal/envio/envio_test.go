package envio

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func arquivo(t *testing.T, nome string, n int) (string, []byte) {
	t.Helper()
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i * 7)
	}
	p := filepath.Join(t.TempDir(), nome)
	if err := os.WriteFile(p, b, 0o640); err != nil {
		t.Fatal(err)
	}
	return p, b
}

// servidor imita um armazenamento de objetos: confere o Content-MD5, guarda o
// corpo e devolve o MD5 como ETag. As primeiras "quedas" requisições derrubam
// a conexão no meio e a seguinte responde 503.
type servidor struct {
	mu      sync.Mutex
	quedas  int
	pedidos int
	objetos map[string][]byte
}

func (s *servidor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.pedidos++
	n := s.pedidos
	s.mu.Unlock()
	if r.URL.Query().Get("assinatura") != "segredo" {
		http.Error(w, "<Error><Code>AccessDenied</Code></Error>", http.StatusForbidden)
		return
	}
	if n <= s.quedas {
		io.CopyN(io.Discard, r.Body, 1000)
		c, _, _ := w.(http.Hijacker).Hijack()
		c.Close() // rede caiu no meio do envio
		return
	}
	if n == s.quedas+1 && s.quedas > 0 {
		http.Error(w, "indisponível", http.StatusServiceUnavailable)
		return
	}
	b, _ := io.ReadAll(r.Body)
	soma := md5.Sum(b)
	if r.Header.Get("Content-MD5") != base64.StdEncoding.EncodeToString(soma[:]) {
		http.Error(w, "BadDigest", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.objetos[r.URL.Path] = b
	s.mu.Unlock()
	w.Header().Set("ETag", `"`+hex.EncodeToString(soma[:])+`"`)
}

func TestEnvioSobreviveAQuedaDeRede(t *testing.T) {
	s := &servidor{quedas: 2, objetos: map[string][]byte{}}
	ts := httptest.NewServer(s)
	defer ts.Close()
	arq, conteudo := arquivo(t, "pacote.zip", 300000)
	var log []string
	o := Opcoes{PermitirHTTP: true, Espera: 5 * time.Millisecond, Log: func(f string, a ...any) { log = append(log, fmt.Sprintf(f, a...)) }}
	rs, err := Enviar(context.Background(), ts.URL+"/balde/caso/pacote.zip?assinatura=segredo", []string{arq}, o)
	if err != nil {
		t.Fatal(err)
	}
	soma := sha256.Sum256(conteudo)
	r := rs[0]
	if r.Tentativas != 4 || r.SHA256 != hex.EncodeToString(soma[:]) || r.Bytes != 300000 || !strings.Contains(r.Conferencia, "mesmo MD5") || r.ETag != r.MD5 {
		t.Errorf("recibo: %+v", r)
	}
	if string(s.objetos["/balde/caso/pacote.zip"]) != string(conteudo) {
		t.Error("o conteúdo no destino difere do original")
	}
	// A assinatura da URL não pode aparecer no recibo nem no registro.
	if strings.Contains(r.Destino+strings.Join(log, "\n"), "segredo") {
		t.Errorf("assinatura da URL vazou: %s\n%s", r.Destino, strings.Join(log, "\n"))
	}
}

func TestErrosDefinitivosNaoRepetem(t *testing.T) {
	s := &servidor{objetos: map[string][]byte{}}
	ts := httptest.NewServer(s)
	defer ts.Close()
	arq, _ := arquivo(t, "pacote.zip", 100)
	o := Opcoes{PermitirHTTP: true, Espera: time.Millisecond}
	_, err := Enviar(context.Background(), ts.URL+"/x?assinatura=errada", []string{arq}, o)
	if err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "1 tentativa") || strings.Contains(err.Error(), "errada") {
		t.Errorf("403: %v", err)
	}
	// servidor que nunca responde direito: desiste depois do limite de tentativas
	fora := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", 503) }))
	defer fora.Close()
	o.Tentativas = 3
	_, err = Enviar(context.Background(), fora.URL+"/x", []string{arq}, o)
	if err == nil || !strings.Contains(err.Error(), "3 tentativa") {
		t.Errorf("503: %v", err)
	}
	// destino que grava outra coisa (ETag diferente) é erro
	troca := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("ETag", `"00000000000000000000000000000000"`)
	}))
	defer troca.Close()
	if _, err := Enviar(context.Background(), troca.URL+"/x", []string{arq}, o); err == nil || !strings.Contains(err.Error(), "diferente") {
		t.Errorf("ETag divergente: %v", err)
	}
	// http:// só com permissão explícita; URL sem {arquivo} só leva um arquivo
	if _, err := Enviar(context.Background(), ts.URL+"/x", []string{arq}, Opcoes{}); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Errorf("http sem permissão: %v", err)
	}
	if _, err := Enviar(context.Background(), ts.URL+"/x", []string{arq, arq}, o); err == nil || !strings.Contains(err.Error(), Marcador) {
		t.Errorf("vários arquivos numa URL: %v", err)
	}
}

func TestPacoteInteiroComMarcadorEPasta(t *testing.T) {
	d := t.TempDir()
	pacote := filepath.Join(d, "host_caso.zip.age")
	for _, n := range []string{"host_caso.zip.age", "host_caso.zip.age.sha256", "host_caso.zip.sha256", "host_caso.zip.sig", "host_caso.zip.tsr", "outro.txt"} {
		os.WriteFile(filepath.Join(d, n), []byte("conteúdo de "+n), 0o640)
	}
	arqs := ArquivosDoPacote(pacote)
	if len(arqs) != 5 || filepath.Base(arqs[0]) != "host_caso.zip.age" {
		t.Fatalf("arquivos do pacote: %v", arqs)
	}
	s := &servidor{objetos: map[string][]byte{}}
	ts := httptest.NewServer(s)
	defer ts.Close()
	rs, err := Enviar(context.Background(), ts.URL+"/balde/"+Marcador+"?assinatura=segredo", arqs, Opcoes{PermitirHTTP: true})
	if err != nil || len(rs) != 5 || len(s.objetos) != 5 || string(s.objetos["/balde/host_caso.zip.sig"]) != "conteúdo de host_caso.zip.sig" {
		t.Fatalf("envio com marcador: %v, %d recibos, %d objetos", err, len(rs), len(s.objetos))
	}

	// pasta de rede
	pasta := filepath.Join(t.TempDir(), "compartilhamento", "caso")
	rs, err = Enviar(context.Background(), pasta, arqs, Opcoes{})
	if err != nil || len(rs) != 5 || !strings.Contains(rs[0].Conferencia, "SHA-256 igual") {
		t.Fatalf("pasta: %v %+v", err, rs)
	}
	b, _ := os.ReadFile(filepath.Join(pasta, "host_caso.zip.age"))
	if string(b) != "conteúdo de host_caso.zip.age" {
		t.Error("cópia difere")
	}
	if m, _ := filepath.Glob(filepath.Join(pasta, "*.enviando")); len(m) != 0 {
		t.Errorf("sobrou arquivo provisório: %v", m)
	}
	// repetir o envio é inofensivo; um arquivo diferente com o mesmo nome é erro
	if rs, err = Enviar(context.Background(), pasta, arqs[:1], Opcoes{}); err != nil || !strings.Contains(rs[0].Conferencia, "já estava") {
		t.Errorf("reenvio: %v", err)
	}
	os.WriteFile(filepath.Join(pasta, "host_caso.zip.age"), []byte("trocado"), 0o640)
	if _, err = Enviar(context.Background(), pasta, arqs[:1], Opcoes{Espera: time.Millisecond}); err == nil || !strings.Contains(err.Error(), "diferente") {
		t.Errorf("arquivo trocado no destino: %v", err)
	}
	nome, err := GravarRecibo(pacote, rs)
	if b, _ := os.ReadFile(nome); err != nil || !strings.Contains(string(b), `"sha256"`) {
		t.Errorf("recibo: %v", err)
	}
}

func TestSemSegredo(t *testing.T) {
	for de, para := range map[string]string{
		"https://s3.example.com/b/k.zip?X-Amz-Signature=abc&X-Amz-Credential=AKIA": "https://s3.example.com/b/k.zip",
		"https://usuario:senha@host/x?sig=1#y":                                     "https://host/x",
		`\\servidor\coletas\caso`:                                                  `\\servidor\coletas\caso`,
	} {
		if got := SemSegredo(de); got != para {
			t.Errorf("%s -> %s", de, got)
		}
	}
}
