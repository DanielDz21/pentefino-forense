package assinatura

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestAssinarVerificar(t *testing.T) {
	dir := t.TempDir()
	pPriv, pPub, err := GerarChaves(dir)
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := LerPrivada(pPriv)
	pub, _ := LerPublica(pPub)
	pacote := filepath.Join(dir, "coleta.zip")
	os.WriteFile(pacote, []byte("conteudo da evidencia"), 0o644)
	if _, err := Assinar(pacote, priv, "Analista", ""); err != nil {
		t.Fatal(err)
	}
	r, err := Verificar(pacote, pub)
	if err != nil || !r.AssinaturaOK || !r.ChaveConfiavel {
		t.Fatalf("verificação falhou: %v %+v", err, r)
	}
	// outra chave não deve ser aceita como confiável
	_, outraPub, _ := GerarChaves(filepath.Join(dir, "outra"))
	op, _ := LerPublica(outraPub)
	if r, _ := Verificar(pacote, op); r.AssinaturaOK || r.ChaveConfiavel {
		t.Fatal("assinatura aceita com chave errada")
	}
	// adulteração do pacote
	os.WriteFile(pacote, []byte("conteudo adulterado"), 0o644)
	if r, _ := Verificar(pacote, pub); r.HashConfere || r.AssinaturaOK {
		t.Fatal("adulteração não detectada")
	}
}

// tsaDeTeste sobe uma TSA local com o openssl e devolve a URL e a pasta com o
// certificado dela (tsa.crt). Pula o teste se o openssl não estiver disponível.
func tsaDeTeste(t *testing.T) (string, string) {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil || runtime.GOOS == "windows" {
		t.Skip("openssl não disponível (ou Windows, onde o openssl do Git não lida com os caminhos da configuração)")
	}
	d := t.TempDir()
	cnf := `[ tsa ]
default_tsa = tsa_cfg
[ tsa_cfg ]
dir = ` + d + `
serial = $dir/serial
signer_cert = $dir/tsa.crt
signer_key = $dir/tsa.key
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256
accuracy = secs:1
ess_cert_id_alg = sha256
[ req ]
distinguished_name = dn
prompt = no
[ dn ]
CN = TSA de teste
[ ext ]
extendedKeyUsage = critical,timeStamping
basicConstraints = CA:FALSE
`
	os.WriteFile(filepath.Join(d, "tsa.cnf"), []byte(cnf), 0o644)
	os.WriteFile(filepath.Join(d, "serial"), []byte("01\n"), 0o644)
	out, err := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", filepath.Join(d, "tsa.key"),
		"-out", filepath.Join(d, "tsa.crt"), "-days", "2", "-config", filepath.Join(d, "tsa.cnf"), "-extensions", "ext").CombinedOutput()
	if err != nil {
		t.Skipf("não foi possível criar certificado de TSA: %v %s", err, out)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		qf := filepath.Join(d, "req.tsq")
		os.WriteFile(qf, q, 0o644)
		resp, err := exec.Command("openssl", "ts", "-reply", "-config", filepath.Join(d, "tsa.cnf"), "-queryfile", qf).Output()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Write(resp)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, d
}

// TestCarimboComOpenSSL confere o carimbo do tempo com o próprio openssl.
func TestCarimboComOpenSSL(t *testing.T) {
	url, d := tsaDeTeste(t)
	pPriv, _, _ := GerarChaves(filepath.Join(d, "k"))
	priv, _ := LerPrivada(pPriv)
	pacote := filepath.Join(d, "coleta.zip")
	os.WriteFile(pacote, []byte("evidencia"), 0o644)
	a, err := Assinar(pacote, priv, "", url)
	if err != nil {
		t.Fatal(err)
	}
	if a.CarimboHorario.IsZero() {
		t.Fatal("carimbo sem horário")
	}
	r, err := Verificar(pacote, nil)
	if err != nil || r.Carimbo == nil || r.ErroCarimbo != "" {
		t.Fatalf("verificação do carimbo: %v %+v", err, r)
	}
	// O próprio openssl deve validar o token contra o arquivo.
	v, err := exec.Command("openssl", "ts", "-verify", "-token_in", "-in", pacote+".tsr", "-data", pacote, "-CAfile", filepath.Join(d, "tsa.crt")).CombinedOutput()
	if err != nil {
		t.Fatalf("openssl ts -verify: %v %s", err, v)
	}
}
