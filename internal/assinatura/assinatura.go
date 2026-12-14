// Package assinatura assina digitalmente pacotes de evidência (Ed25519) e
// obtém carimbo do tempo RFC 3161, reforçando o valor probatório da coleta.
package assinatura

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

const (
	ArquivoPrivada = "pentefino_chave_privada.pem"
	ArquivoPublica = "pentefino_chave_publica.pem"
)

// Assinatura é o conteúdo do arquivo <pacote>.sig.
type Assinatura struct {
	Formato        string    `json:"formato"`
	Arquivo        string    `json:"arquivo"`
	SHA256         string    `json:"sha256"`
	Tamanho        int64     `json:"tamanho_bytes"`
	Algoritmo      string    `json:"algoritmo"`
	Assinatura     string    `json:"assinatura_base64"`
	ChavePublica   string    `json:"chave_publica_base64"`
	ImpressaoChave string    `json:"impressao_digital_chave"`
	Responsavel    string    `json:"responsavel,omitempty"`
	AssinadoEm     time.Time `json:"assinado_em_utc"`
	CarimboTSA     string    `json:"carimbo_tsa,omitempty"`
	CarimboArquivo string    `json:"carimbo_arquivo,omitempty"`
	CarimboHorario time.Time `json:"carimbo_horario_utc,omitempty"`
}

// ImpressaoDigital devolve os 16 primeiros bytes do SHA-256 da chave pública, em hexadecimal agrupado.
func ImpressaoDigital(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	h := hex.EncodeToString(s[:16])
	out := ""
	for i := 0; i < len(h); i += 4 {
		if i > 0 {
			out += ":"
		}
		out += h[i : i+4]
	}
	return out
}

// GerarChaves cria um par Ed25519 na pasta indicada. A chave privada fica com permissão 0600.
func GerarChaves(dir string) (string, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	privDER, _ := x509.MarshalPKCS8PrivateKey(priv)
	pubDER, _ := x509.MarshalPKIXPublicKey(pub)
	pPriv, pPub := filepath.Join(dir, ArquivoPrivada), filepath.Join(dir, ArquivoPublica)
	if err := escreverNovo(pPriv, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		return "", "", err
	}
	if err := escreverNovo(pPub, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
		return "", "", err
	}
	return pPriv, pPub, nil
}

func escreverNovo(p string, b []byte, modo os.FileMode) error {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, modo)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// LerPrivada carrega uma chave privada Ed25519 em PEM (PKCS#8).
func LerPrivada(p string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("arquivo de chave privada inválido (PEM esperado)")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("a chave privada não é Ed25519")
	}
	return priv, nil
}

// LerPublica carrega uma chave pública Ed25519 em PEM.
func LerPublica(p string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("arquivo de chave pública inválido (PEM esperado)")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("a chave pública não é Ed25519")
	}
	return pub, nil
}

// mensagem é o que efetivamente se assina: vincula nome, tamanho e hash do pacote.
func mensagem(a *Assinatura) []byte {
	return []byte(fmt.Sprintf("pentefino-forense/assinatura/v1\narquivo=%s\ntamanho=%d\nsha256=%s\n", a.Arquivo, a.Tamanho, a.SHA256))
}

// Assinar assina o pacote e grava <pacote>.sig. Se tsa não for vazio, também
// obtém um carimbo do tempo RFC 3161 sobre o hash do pacote e grava <pacote>.tsr.
func Assinar(pacote string, priv ed25519.PrivateKey, responsavel, tsa string) (*Assinatura, error) {
	sum, n, err := evidence.HashFile(pacote)
	if err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	a := &Assinatura{Formato: "pentefino-forense/assinatura/v1", Arquivo: filepath.Base(pacote), SHA256: sum, Tamanho: n,
		Algoritmo: "Ed25519", ChavePublica: base64.StdEncoding.EncodeToString(pub), ImpressaoChave: ImpressaoDigital(pub),
		Responsavel: responsavel, AssinadoEm: time.Now().UTC()}
	a.Assinatura = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, mensagem(a)))
	if tsa != "" {
		digest, _ := hex.DecodeString(sum)
		tsr, info, err := Carimbar(tsa, digest)
		if err != nil {
			return nil, fmt.Errorf("carimbo do tempo: %w", err)
		}
		a.CarimboTSA, a.CarimboArquivo, a.CarimboHorario = tsa, a.Arquivo+".tsr", info.Horario
		if err := os.WriteFile(pacote+".tsr", tsr, 0o640); err != nil {
			return nil, err
		}
	}
	b, _ := json.MarshalIndent(a, "", "  ")
	return a, os.WriteFile(pacote+".sig", b, 0o640)
}

// ResultadoVerificacao resume a verificação da assinatura.
type ResultadoVerificacao struct {
	Assinatura     *Assinatura
	HashConfere    bool
	AssinaturaOK   bool
	ChaveConfiavel bool // a chave pública confere com a informada pelo usuário
	Carimbo        *InfoCarimbo
	ErroCarimbo    string
}

// Verificar confere o .sig (e o .tsr, se houver) de um pacote.
// Se pubConfiavel for nil, a assinatura é conferida com a chave embutida, e
// ChaveConfiavel fica falso: o usuário deve comparar a impressão digital.
func Verificar(pacote string, pubConfiavel ed25519.PublicKey) (*ResultadoVerificacao, error) {
	b, err := os.ReadFile(pacote + ".sig")
	if err != nil {
		return nil, err
	}
	var a Assinatura
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, fmt.Errorf(".sig inválido: %w", err)
	}
	r := &ResultadoVerificacao{Assinatura: &a}
	sum, _, err := evidence.HashFile(pacote)
	if err != nil {
		return nil, err
	}
	r.HashConfere = sum == a.SHA256
	pubB, err := base64.StdEncoding.DecodeString(a.ChavePublica)
	if err != nil || len(pubB) != ed25519.PublicKeySize {
		return r, errors.New("chave pública do .sig inválida")
	}
	pub := ed25519.PublicKey(pubB)
	if pubConfiavel != nil {
		r.ChaveConfiavel = pub.Equal(pubConfiavel)
		pub = pubConfiavel
	}
	sig, _ := base64.StdEncoding.DecodeString(a.Assinatura)
	r.AssinaturaOK = r.HashConfere && ed25519.Verify(pub, mensagem(&a), sig)
	if tsr, err := os.ReadFile(pacote + ".tsr"); err == nil {
		digest, _ := hex.DecodeString(sum)
		info, err := LerCarimbo(tsr)
		if err != nil {
			r.ErroCarimbo = err.Error()
		} else if !info.ConfereCom(digest) {
			r.ErroCarimbo = "o carimbo do tempo não corresponde ao hash do pacote"
		} else {
			r.Carimbo = info
		}
	}
	return r, nil
}
