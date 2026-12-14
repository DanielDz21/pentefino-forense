package assinatura

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// cadeiaDeTeste gera raiz, autoridade intermediária e certificado de titular
// no desenho da ICP-Brasil (política 2.16.76.1.2.1.x no certificado final).
// Nada aqui é certificado de verdade.
type cadeiaDeTeste struct {
	raiz, inter *x509.Certificate
	titular     *Certificado
	pool        *x509.CertPool
}

var oidDeTeste, _ = x509.OIDFromInts([]uint64{2, 16, 76, 1, 2, 1, 999})

func novaCadeia(t testing.TB, ecdsaNoTitular bool) *cadeiaDeTeste {
	t.Helper()
	emitir := func(modelo, pai *x509.Certificate, pub crypto.PublicKey, chavePai crypto.Signer) *x509.Certificate {
		b, err := x509.CreateCertificate(rand.Reader, modelo, pai, pub, chavePai)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(b)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	agora := time.Now()
	kRaiz, _ := rsa.GenerateKey(rand.Reader, 2048)
	mRaiz := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{Country: []string{"BR"}, Organization: []string{"Teste"}, CommonName: "AC Raiz de Teste"},
		NotBefore: agora.Add(-time.Hour), NotAfter: agora.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raiz := emitir(mRaiz, mRaiz, &kRaiz.PublicKey, kRaiz)
	kInter, _ := rsa.GenerateKey(rand.Reader, 2048)
	mInter := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{Country: []string{"BR"}, Organization: []string{"Teste"}, CommonName: "AC Intermediária de Teste"},
		NotBefore: agora.Add(-time.Hour), NotAfter: agora.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	inter := emitir(mInter, raiz, &kInter.PublicKey, kRaiz)
	var chave crypto.Signer
	if ecdsaNoTitular {
		chave, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	} else {
		chave, _ = rsa.GenerateKey(rand.Reader, 2048)
	}
	mTit := &x509.Certificate{SerialNumber: big.NewInt(0x1234abcd), Subject: pkix.Name{Country: []string{"BR"}, Organization: []string{"Teste"}, CommonName: "FULANO DE TESTE:00000000191"},
		NotBefore: agora.Add(-time.Hour), NotAfter: agora.Add(12 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageEmailProtection}, Policies: []x509.OID{oidDeTeste}}
	tit := emitir(mTit, inter, chave.Public(), kInter)
	pool := x509.NewCertPool()
	pool.AddCert(raiz)
	return &cadeiaDeTeste{raiz: raiz, inter: inter, pool: pool, titular: &Certificado{Chave: chave, Cert: tit, Cadeia: []*x509.Certificate{inter}}}
}

func TestAssinarEVerificarCMS(t *testing.T) {
	for _, ec := range []bool{false, true} {
		c := novaCadeia(t, ec)
		resumo := sha256.Sum256([]byte("pacote de evidência"))
		pol := &Politica{OID: asn1.ObjectIdentifier{2, 16, 76, 1, 7, 1, 1, 2, 3}, Hash: resumo[:], URI: "http://exemplo.invalid/politica.der"}
		cms, err := AssinarCMS(resumo[:], c.titular, OpcoesICP{Politica: pol})
		if err != nil {
			t.Fatal(err)
		}
		r, err := VerificarCMS(cms, resumo[:], c.pool)
		if err != nil {
			t.Fatal(err)
		}
		if !r.Valida() || r.Titular != "FULANO DE TESTE:00000000191" || r.Raiz != "AC Raiz de Teste" || !r.ICPBrasil || r.Politica != "2.16.76.1.7.1.1.2.3" ||
			time.Since(r.DeclaradoEm) > time.Minute || r.Serial != "1234abcd" {
			t.Errorf("ecdsa=%v: resultado inesperado: %+v", ec, r)
		}
		// outro conteúdo
		outro := sha256.Sum256([]byte("pacote trocado"))
		if r, err := VerificarCMS(cms, outro[:], c.pool); err != nil || r.ResumoOK || r.Valida() || !r.AssinaturaOK {
			t.Errorf("conteúdo trocado devia falhar só no resumo: %+v %v", r, err)
		}
		// raiz que não é a que emitiu
		if r, err := VerificarCMS(cms, resumo[:], novaCadeia(t, false).pool); err != nil || r.CadeiaOK || r.Valida() || r.ErroCadeia == "" {
			t.Errorf("raiz estranha devia reprovar a cadeia: %+v %v", r, err)
		}
		// sem raiz nenhuma: assinatura confere, cadeia não conferida
		if r, err := VerificarCMS(cms, resumo[:], nil); err != nil || !r.AssinaturaOK || r.CadeiaOK || !strings.Contains(r.ErroCadeia, "não foi conferida") {
			t.Errorf("sem raízes: %+v %v", r, err)
		}
		// um bit trocado em cada posição do fim (valor da assinatura e certificados) nunca valida
		for _, pos := range []int{len(cms) - 5, len(cms) - 40, len(cms) / 2, len(cms) / 3} {
			ruim := append([]byte{}, cms...)
			ruim[pos] ^= 1
			if r, err := VerificarCMS(ruim, resumo[:], c.pool); err == nil && r.Valida() {
				t.Errorf("assinatura adulterada na posição %d foi aceita", pos)
			}
		}
	}
}

func TestCertificadoForaDaValidade(t *testing.T) {
	c := novaCadeia(t, false)
	resumo := sha256.Sum256([]byte("x"))
	if _, err := AssinarCMS(resumo[:], c.titular, OpcoesICP{Quando: time.Now().Add(48 * time.Hour)}); err == nil || !strings.Contains(err.Error(), "fora da validade") {
		t.Errorf("devia recusar certificado vencido: %v", err)
	}
	if _, err := AssinarCMS([]byte("curto"), c.titular, OpcoesICP{}); err == nil {
		t.Error("devia recusar resumo que não é SHA-256")
	}
}

func TestPfxEPacote(t *testing.T) {
	c := novaCadeia(t, false)
	dir := t.TempDir()
	pfx, err := pkcs12.Modern.Encode(c.titular.Chave, c.titular.Cert, c.titular.Cadeia, "senha-de-teste")
	if err != nil {
		t.Fatal(err)
	}
	arq := filepath.Join(dir, "titular.pfx")
	os.WriteFile(arq, pfx, 0o600)
	if _, err := LerCertificado(arq, "errada"); err == nil || !strings.Contains(err.Error(), "senha") {
		t.Errorf("senha errada: %v", err)
	}
	cert, err := LerCertificado(arq, "senha-de-teste")
	if err != nil || cert.Titular() != "FULANO DE TESTE:00000000191" || len(cert.Cadeia) != 1 {
		t.Fatalf("pfx: %+v %v", cert, err)
	}
	pacote := filepath.Join(dir, "coleta.zip")
	os.WriteFile(pacote, []byte("conteúdo do pacote"), 0o640)
	if _, err := VerificarPacoteICP(pacote, c.pool); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("sem .p7s devia dar ErrNotExist: %v", err)
	}
	if err := AssinarPacoteICP(pacote, cert, OpcoesICP{}); err != nil {
		t.Fatal(err)
	}
	// raízes vindas de arquivo PEM, como o -raizes
	raizPEM := filepath.Join(dir, "raiz.pem")
	os.WriteFile(raizPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.raiz.Raw}), 0o644)
	pool, n, err := Raizes(raizPEM)
	if err != nil || n < 1 {
		t.Fatal(err, n)
	}
	if r, err := VerificarPacoteICP(pacote, pool); err != nil || !r.Valida() {
		t.Errorf("pacote: %+v %v", r, err)
	}
	os.WriteFile(pacote, []byte("conteúdo do pacote alterado"), 0o640)
	if r, err := VerificarPacoteICP(pacote, pool); err != nil || r.Valida() {
		t.Errorf("pacote alterado foi aceito: %+v %v", r, err)
	}
	if _, _, err := Raizes(filepath.Join(dir, "titular.pfx")); err == nil {
		t.Error("arquivo sem certificado devia dar erro no -raizes")
	}
}

// A mesma assinatura tem de ser aceita pelo OpenSSL, que é a referência.
func TestCMSConfereComOpenSSL(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl não instalado")
	}
	for _, ec := range []bool{false, true} {
		c := novaCadeia(t, ec)
		dir := t.TempDir()
		conteudo := []byte("pacote conferido pelo openssl\n")
		resumo := sha256.Sum256(conteudo)
		cms, err := AssinarCMS(resumo[:], c.titular, OpcoesICP{Politica: PoliticaPadrao(c.titular, false)})
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, "dado"), conteudo, 0o644)
		os.WriteFile(filepath.Join(dir, "dado.p7s"), cms, 0o644)
		os.WriteFile(filepath.Join(dir, "raiz.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.raiz.Raw}), 0o644)
		cmd := exec.Command("openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", "dado.p7s", "-content", "dado", "-CAfile", "raiz.pem", "-purpose", "any", "-out", os.DevNull)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("ecdsa=%v: o openssl recusou a assinatura: %v\n%s", ec, err, out)
		}
		os.WriteFile(filepath.Join(dir, "dado"), []byte("outro"), 0o644)
		cmd = exec.Command("openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", "dado.p7s", "-content", "dado", "-CAfile", "raiz.pem", "-purpose", "any", "-out", os.DevNull)
		cmd.Dir = dir
		if err := cmd.Run(); err == nil {
			t.Error("o openssl aceitou conteúdo trocado")
		}
	}
}

func FuzzVerificarCMS(f *testing.F) {
	c := novaCadeia(f, false)
	resumo := sha256.Sum256([]byte("semente"))
	cms, _ := AssinarCMS(resumo[:], c.titular, OpcoesICP{})
	f.Add(cms)
	f.Add([]byte{0x30, 0x03, 0x06, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := VerificarCMS(b, resumo[:], c.pool); err == nil && r == nil {
			t.Fatal("sem erro e sem resultado")
		}
	})
}

// O carimbo do tempo embutido prova quando a assinatura existia: com ele, a
// cadeia é conferida naquele instante, e um carimbo de outra assinatura é recusado.
func TestCarimboEmbutido(t *testing.T) {
	url, _ := tsaDeTeste(t)
	c := novaCadeia(t, false)
	resumo := sha256.Sum256([]byte("pacote com carimbo"))
	cms, err := AssinarCMS(resumo[:], c.titular, OpcoesICP{TSA: url})
	if err != nil {
		t.Fatal(err)
	}
	r, err := VerificarCMS(cms, resumo[:], c.pool)
	if err != nil || !r.Valida() || r.Carimbo == nil || r.ErroCarimbo != "" || time.Since(r.Carimbo.Horario) > time.Minute {
		t.Fatalf("carimbo embutido: %+v %v", r, err)
	}
	// o carimbo de uma assinatura colado em outra não confere
	outra, err := AssinarCMS(resumo[:], novaCadeia(t, false).titular, OpcoesICP{TSA: url})
	if err != nil {
		t.Fatal(err)
	}
	ini := bytes.Index(cms, []byte{0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0e})
	iniOutra := bytes.Index(outra, []byte{0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0e})
	if ini < 0 || iniOutra < 0 || len(cms)-ini != len(outra)-iniOutra {
		t.Skip("carimbos de tamanhos diferentes: troca não montada")
	}
	trocada := append(append([]byte{}, cms[:ini]...), outra[iniOutra:]...)
	if r, err := VerificarCMS(trocada, resumo[:], c.pool); err == nil && (r.Carimbo != nil || r.ErroCarimbo == "") {
		t.Errorf("carimbo de outra assinatura foi aceito: %+v", r)
	}
	// PDF com carimbo: tem de caber no espaço reservado
	assinado, err := AssinarPDF(pdfDeTeste(t), c.titular, "", OpcoesICP{TSA: url})
	if err != nil {
		t.Fatal(err)
	}
	if r, tudo, err := VerificarPDF(assinado, c.pool); err != nil || !r.Valida() || !tudo || r.Carimbo == nil {
		t.Errorf("PDF com carimbo: %+v %v %v", r, tudo, err)
	}
}

func TestRaizesEPoliticasEmbutidas(t *testing.T) {
	pool, n, err := Raizes("")
	if err != nil || n != 2 || pool == nil {
		t.Fatalf("raízes embutidas: %d %v", n, err)
	}
	c := novaCadeia(t, false)
	if p := PoliticaPadrao(c.titular, false); p == nil || p.OID.String() != "2.16.76.1.7.1.1.2.3" || len(p.Hash) != sha256.Size {
		t.Errorf("política CAdES: %+v", p)
	}
	if p := PoliticaPadrao(c.titular, true); p == nil || p.OID.String() != "2.16.76.1.7.1.11.1.1" {
		t.Errorf("política PAdES: %+v", p)
	}
	semICP := *c.titular.Cert
	semICP.Policies = nil
	if p := PoliticaPadrao(&Certificado{Cert: &semICP}, false); p != nil {
		t.Errorf("certificado fora da ICP-Brasil não declara política: %+v", p)
	}
	// certificado de teste não chega às raízes de verdade
	resumo := sha256.Sum256([]byte("x"))
	cms, _ := AssinarCMS(resumo[:], c.titular, OpcoesICP{})
	if r, err := VerificarCMS(cms, resumo[:], pool); err != nil || r.CadeiaOK || r.ErroCadeia == "" {
		t.Errorf("cadeia de teste aceita pelas raízes da ICP-Brasil: %+v %v", r, err)
	}
}
