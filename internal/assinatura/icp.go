package assinatura

// Assinatura com certificado ICP-Brasil: CMS (RFC 5652) no perfil CAdES-BES
// (ETSI TS 101 733), destacada do conteúdo, feita com certificado A1 (.pfx).
// O ASN.1 é montado aqui, como no carimbo do tempo (rfc3161.go).
//
// O que não é feito: consulta de revogação (LCR ou OCSP) e certificado A3
// (token ou cartão), que exige PKCS#11.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"embed"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

var (
	oidDados          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidDadosAssinados = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTipoConteudo   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidResumo         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidHoraAssinatura = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	oidCertAssinante  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47} // signingCertificateV2
	oidPolitica       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 15} // signaturePolicyIdentifier
	oidCarimboAssin   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14} // signatureTimeStampToken
	oidURIPolitica    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 5, 1}
	oidRSA            = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSASHA256      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidECDSASHA256    = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
)

// prefixoICP é o arco de OIDs da ICP-Brasil: as políticas de certificado
// (2.16.76.1.2.x) ficam debaixo dele.
const prefixoICP = "2.16.76.1."

// ArquivoICP é a extensão da assinatura destacada do pacote.
const ArquivoICP = ".p7s"

//go:embed raizes
var raizesEmbutidas embed.FS

// Certificado é o certificado A1 aberto: a chave, o certificado do titular e
// a cadeia que veio no arquivo.
type Certificado struct {
	Chave  crypto.Signer
	Cert   *x509.Certificate
	Cadeia []*x509.Certificate
}

// Titular devolve o nome comum do certificado.
func (c *Certificado) Titular() string { return c.Cert.Subject.CommonName }

// LerCertificado abre um arquivo PKCS#12 (.pfx ou .p12).
func LerCertificado(arquivo, senha string) (*Certificado, error) {
	b, err := os.ReadFile(arquivo)
	if err != nil {
		return nil, err
	}
	chave, cert, cadeia, err := pkcs12.DecodeChain(b, senha)
	if err != nil {
		if errors.Is(err, pkcs12.ErrIncorrectPassword) {
			return nil, errors.New("senha do certificado incorreta")
		}
		return nil, fmt.Errorf("certificado %s: %w", filepath.Base(arquivo), err)
	}
	assinante, ok := chave.(crypto.Signer)
	if !ok {
		return nil, errors.New("a chave do certificado não serve para assinar")
	}
	switch assinante.Public().(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey:
	default:
		return nil, errors.New("tipo de chave não suportado: são aceitas RSA e ECDSA")
	}
	return &Certificado{Chave: assinante, Cert: cert, Cadeia: cadeia}, nil
}

// Politica identifica a política de assinatura declarada (CAdES-EPES).
type Politica struct {
	OID  asn1.ObjectIdentifier
	Hash []byte // SHA-256 do arquivo da política
	URI  string
}

// Políticas de assinatura AD-RB (referência básica) da ICP-Brasil. O hash é o
// SHA-256 do arquivo da política; origem e conferência em raizes/LEIAME.md.
var (
	politicaCAdES = Politica{OID: asn1.ObjectIdentifier{2, 16, 76, 1, 7, 1, 1, 2, 3}, URI: "http://politicas.icpbrasil.gov.br/PA_AD_RB_v2_3.der",
		Hash: hexa("e98bc76b0149e632cd639de76682ee72d97f927c255c28b04a3dbcfec632285f")}
	politicaPAdES = Politica{OID: asn1.ObjectIdentifier{2, 16, 76, 1, 7, 1, 11, 1, 1}, URI: "http://politicas.icpbrasil.gov.br/PA_PAdES_AD_RB_v1_1.der",
		Hash: hexa("95752d26ca974d46675ae7fb787b606a71ea941f26b59f6b6a321f97d63b9cb1")}
)

func hexa(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// certICPBrasil diz se o certificado declara política da ICP-Brasil.
func certICPBrasil(c *x509.Certificate) bool {
	for _, p := range c.Policies {
		if strings.HasPrefix(p.String(), prefixoICP) {
			return true
		}
	}
	return false
}

// PoliticaPadrao devolve a política AD-RB a declarar com este certificado:
// a do CAdES ou a do PAdES. Certificado que não é da ICP-Brasil não declara
// política (devolve nil): a assinatura sai no perfil básico.
func PoliticaPadrao(c *Certificado, pdf bool) *Politica {
	if !certICPBrasil(c.Cert) {
		return nil
	}
	p := politicaCAdES
	if pdf {
		p = politicaPAdES
	}
	return &p
}

// OpcoesICP controla a montagem da assinatura.
type OpcoesICP struct {
	Quando     time.Time // horário declarado; zero = agora
	SemHorario bool      // PAdES: o horário vai no dicionário do PDF, não no CMS
	Politica   *Politica
	TSA        string // URL de carimbo do tempo: o carimbo vai embutido na assinatura
}

func der(v any, params ...string) []byte {
	var b []byte
	var err error
	if len(params) > 0 {
		b, err = asn1.MarshalWithParams(v, params[0])
	} else {
		b, err = asn1.Marshal(v)
	}
	if err != nil {
		panic("assinatura: ASN.1 interno inválido: " + err.Error()) // só com erro de programação
	}
	return b
}

func bruto(classe, etiqueta int, composto bool, corpo []byte) []byte {
	return der(asn1.RawValue{Class: classe, Tag: etiqueta, IsCompound: composto, Bytes: corpo})
}

func atributo(oid asn1.ObjectIdentifier, valor []byte) []byte {
	return bruto(asn1.ClassUniversal, asn1.TagSequence, true, append(der(oid), bruto(asn1.ClassUniversal, asn1.TagSet, true, valor)...))
}

// conjunto junta os atributos na ordem que o DER exige (SET OF ordenado).
func conjunto(attrs [][]byte) []byte {
	sort.Slice(attrs, func(i, j int) bool { return bytes.Compare(attrs[i], attrs[j]) < 0 })
	return bytes.Join(attrs, nil)
}

var algSHA256 = algoritmo{Algorithm: oidSHA256, Parameters: asn1.NullRawValue}

// AssinarCMS monta a assinatura destacada sobre um conteúdo cujo SHA-256 é
// "resumo". Devolve o ContentInfo em DER.
func AssinarCMS(resumo []byte, c *Certificado, op OpcoesICP) ([]byte, error) {
	if len(resumo) != sha256.Size {
		return nil, errors.New("o resumo do conteúdo precisa ser SHA-256")
	}
	quando := op.Quando
	if quando.IsZero() {
		quando = time.Now()
	}
	if quando.Before(c.Cert.NotBefore) || quando.After(c.Cert.NotAfter) {
		return nil, fmt.Errorf("certificado fora da validade (vale de %s a %s)", c.Cert.NotBefore.Format("02/01/2006"), c.Cert.NotAfter.Format("02/01/2006"))
	}
	impressao := sha256.Sum256(c.Cert.Raw)
	// ESSCertIDv2 com o emissor e o número de série, como os validadores pedem
	emissorSerial := bruto(asn1.ClassUniversal, asn1.TagSequence, true, append(
		bruto(asn1.ClassUniversal, asn1.TagSequence, true, bruto(asn1.ClassContextSpecific, 4, true, c.Cert.RawIssuer)),
		der(c.Cert.SerialNumber)...))
	essCert := bruto(asn1.ClassUniversal, asn1.TagSequence, true, append(der(impressao[:]), emissorSerial...))
	certAssinante := bruto(asn1.ClassUniversal, asn1.TagSequence, true, bruto(asn1.ClassUniversal, asn1.TagSequence, true, essCert))

	attrs := [][]byte{
		atributo(oidTipoConteudo, der(oidDados)),
		atributo(oidResumo, der(resumo)),
		atributo(oidCertAssinante, certAssinante),
	}
	if !op.SemHorario {
		attrs = append(attrs, atributo(oidHoraAssinatura, der(quando.UTC().Truncate(time.Second), "utc")))
	}
	if p := op.Politica; p != nil {
		corpo := append(der(p.OID), bruto(asn1.ClassUniversal, asn1.TagSequence, true, append(der(algSHA256), der(p.Hash)...))...)
		if p.URI != "" {
			qual := bruto(asn1.ClassUniversal, asn1.TagSequence, true, append(der(oidURIPolitica), der(p.URI, "ia5")...))
			corpo = append(corpo, bruto(asn1.ClassUniversal, asn1.TagSequence, true, qual)...)
		}
		attrs = append(attrs, atributo(oidPolitica, bruto(asn1.ClassUniversal, asn1.TagSequence, true, corpo)))
	}
	assinados := conjunto(attrs)
	// A assinatura é sobre o SET OF com a etiqueta universal; no SignerInfo ele vai com [0].
	h := sha256.Sum256(bruto(asn1.ClassUniversal, asn1.TagSet, true, assinados))
	valor, err := c.Chave.Sign(rand.Reader, h[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("assinatura com o certificado: %w", err)
	}
	algAssin := algoritmo{Algorithm: oidRSASHA256, Parameters: asn1.NullRawValue}
	if _, ok := c.Chave.Public().(*ecdsa.PublicKey); ok {
		algAssin = algoritmo{Algorithm: oidECDSASHA256}
	}
	assinante := der(1)
	assinante = append(assinante, bruto(asn1.ClassUniversal, asn1.TagSequence, true, append(append([]byte{}, c.Cert.RawIssuer...), der(c.Cert.SerialNumber)...))...)
	assinante = append(assinante, der(algSHA256)...)
	assinante = append(assinante, bruto(asn1.ClassContextSpecific, 0, true, assinados)...)
	assinante = append(assinante, der(algAssin)...)
	assinante = append(assinante, der(valor)...)
	if op.TSA != "" {
		hv := sha256.Sum256(valor)
		token, _, err := Carimbar(op.TSA, hv[:])
		if err != nil {
			return nil, fmt.Errorf("carimbo do tempo: %w", err)
		}
		assinante = append(assinante, bruto(asn1.ClassContextSpecific, 1, true, atributo(oidCarimboAssin, token))...)
	}
	var certs []byte
	certs = append(certs, c.Cert.Raw...)
	for _, x := range c.Cadeia {
		certs = append(certs, x.Raw...)
	}
	sd := der(1)
	sd = append(sd, bruto(asn1.ClassUniversal, asn1.TagSet, true, der(algSHA256))...)
	sd = append(sd, bruto(asn1.ClassUniversal, asn1.TagSequence, true, der(oidDados))...)
	sd = append(sd, bruto(asn1.ClassContextSpecific, 0, true, certs)...)
	sd = append(sd, bruto(asn1.ClassUniversal, asn1.TagSet, true, bruto(asn1.ClassUniversal, asn1.TagSequence, true, assinante))...)
	return bruto(asn1.ClassUniversal, asn1.TagSequence, true, append(der(oidDadosAssinados),
		bruto(asn1.ClassContextSpecific, 0, true, bruto(asn1.ClassUniversal, asn1.TagSequence, true, sd))...)), nil
}

// ResultadoICP resume a conferência de uma assinatura CMS.
type ResultadoICP struct {
	Titular      string
	Emissor      string
	Serial       string
	ValidoDe     time.Time
	ValidoAte    time.Time
	DeclaradoEm  time.Time // horário que o assinante declarou (não é prova)
	ResumoOK     bool      // o conteúdo é o que foi assinado
	AssinaturaOK bool      // a assinatura confere com a chave do certificado
	CadeiaOK     bool      // o certificado chega a uma raiz confiável
	Raiz         string
	ICPBrasil    bool // o certificado declara política da ICP-Brasil (2.16.76.1)
	ErroCadeia   string
	Politica     string
	Carimbo      *InfoCarimbo
	ErroCarimbo  string
}

// Valida informa se conteúdo, assinatura e cadeia conferem.
func (r *ResultadoICP) Valida() bool { return r.ResumoOK && r.AssinaturaOK && r.CadeiaOK }

const maxElementos = 256

// elementos devolve os elementos de primeiro nível de um corpo ASN.1.
func elementos(corpo []byte) ([]asn1.RawValue, error) {
	var es []asn1.RawValue
	for len(corpo) > 0 {
		if len(es) >= maxElementos {
			return nil, errors.New("estrutura com elementos demais")
		}
		var e asn1.RawValue
		resto, err := asn1.Unmarshal(corpo, &e)
		if err != nil {
			return nil, err
		}
		es = append(es, e)
		corpo = resto
	}
	return es, nil
}

func universal(e asn1.RawValue, etiqueta int) bool {
	return e.Class == asn1.ClassUniversal && e.Tag == etiqueta
}

func contexto(e asn1.RawValue, etiqueta int) bool {
	return e.Class == asn1.ClassContextSpecific && e.Tag == etiqueta
}

// atributos lê um SET OF Attribute e devolve o primeiro valor de cada um.
func atributos(corpo []byte) (map[string][]byte, error) {
	m := map[string][]byte{}
	es, err := elementos(corpo)
	if err != nil {
		return nil, err
	}
	for _, e := range es {
		var a struct {
			Tipo    asn1.ObjectIdentifier
			Valores asn1.RawValue
		}
		if _, err := asn1.Unmarshal(e.FullBytes, &a); err != nil {
			return nil, err
		}
		var v asn1.RawValue
		if _, err := asn1.Unmarshal(a.Valores.Bytes, &v); err != nil {
			return nil, err
		}
		if _, repetido := m[a.Tipo.String()]; !repetido {
			m[a.Tipo.String()] = v.FullBytes
		}
	}
	return m, nil
}

// VerificarCMS confere uma assinatura destacada contra o SHA-256 do conteúdo.
// "raizes" são as autoridades em que se confia; com nil ou vazio, a cadeia
// fica como não conferida. O erro só volta quando a assinatura não pode ser
// lida; assinatura lida e inválida vem no resultado.
func VerificarCMS(cms, resumo []byte, raizes *x509.CertPool) (*ResultadoICP, error) {
	var ci struct {
		Tipo     asn1.ObjectIdentifier
		Conteudo asn1.RawValue
	}
	if _, err := asn1.Unmarshal(cms, &ci); err != nil {
		return nil, fmt.Errorf("assinatura ilegível: %w", err)
	}
	if !ci.Tipo.Equal(oidDadosAssinados) || !contexto(ci.Conteudo, 0) {
		return nil, errors.New("o arquivo não é uma assinatura CMS (SignedData)")
	}
	var sd asn1.RawValue
	if _, err := asn1.Unmarshal(ci.Conteudo.Bytes, &sd); err != nil || !universal(sd, asn1.TagSequence) {
		return nil, errors.New("SignedData inválido")
	}
	partes, err := elementos(sd.Bytes)
	if err != nil || len(partes) < 4 {
		return nil, errors.New("SignedData inválido")
	}
	var certs []*x509.Certificate
	var assinantes []asn1.RawValue
	for i, p := range partes {
		switch {
		case i >= 3 && contexto(p, 0):
			if certs, err = x509.ParseCertificates(p.Bytes); err != nil {
				return nil, fmt.Errorf("certificados da assinatura: %w", err)
			}
		case i >= 3 && universal(p, asn1.TagSet):
			if assinantes, err = elementos(p.Bytes); err != nil {
				return nil, errors.New("SignerInfos inválido")
			}
		}
	}
	if len(assinantes) != 1 {
		return nil, fmt.Errorf("a assinatura tem %d assinantes; é esperado um", len(assinantes))
	}
	si, err := elementos(assinantes[0].Bytes)
	if err != nil || len(si) < 5 {
		return nil, errors.New("SignerInfo inválido")
	}
	var idEmissor struct {
		Emissor asn1.RawValue
		Serial  *big.Int
	}
	if _, err := asn1.Unmarshal(si[1].FullBytes, &idEmissor); err != nil {
		return nil, errors.New("identificação do assinante não suportada (é esperado emissor e número de série)")
	}
	var algResumo algoritmo
	if _, err := asn1.Unmarshal(si[2].FullBytes, &algResumo); err != nil || !algResumo.Algorithm.Equal(oidSHA256) {
		return nil, errors.New("algoritmo de resumo não suportado: só SHA-256")
	}
	if !contexto(si[3], 0) || len(si) < 6 {
		return nil, errors.New("assinatura sem atributos assinados")
	}
	var algAssin algoritmo
	var valor []byte
	if _, err := asn1.Unmarshal(si[4].FullBytes, &algAssin); err != nil {
		return nil, errors.New("algoritmo de assinatura inválido")
	}
	if _, err := asn1.Unmarshal(si[5].FullBytes, &valor); err != nil {
		return nil, errors.New("valor da assinatura inválido")
	}
	var cert *x509.Certificate
	for _, c := range certs {
		if bytes.Equal(c.RawIssuer, idEmissor.Emissor.FullBytes) && c.SerialNumber.Cmp(idEmissor.Serial) == 0 {
			cert = c
		}
	}
	if cert == nil {
		return nil, errors.New("o certificado do assinante não veio na assinatura")
	}
	r := &ResultadoICP{Titular: cert.Subject.CommonName, Emissor: cert.Issuer.CommonName, Serial: cert.SerialNumber.Text(16),
		ValidoDe: cert.NotBefore, ValidoAte: cert.NotAfter}
	r.ICPBrasil = certICPBrasil(cert)
	attrs, err := atributos(si[3].Bytes)
	if err != nil {
		return nil, errors.New("atributos assinados inválidos")
	}
	var declarado []byte
	if v, ok := attrs[oidResumo.String()]; ok {
		_, _ = asn1.Unmarshal(v, &declarado)
	}
	r.ResumoOK = len(resumo) > 0 && bytes.Equal(declarado, resumo)
	if v, ok := attrs[oidHoraAssinatura.String()]; ok {
		var t time.Time
		if _, err := asn1.Unmarshal(v, &t); err == nil {
			r.DeclaradoEm = t.UTC()
		}
	}
	if v, ok := attrs[oidPolitica.String()]; ok {
		var p struct {
			OID   asn1.ObjectIdentifier
			Resto asn1.RawValue `asn1:"optional"`
		}
		if _, err := asn1.Unmarshal(v, &p); err == nil {
			r.Politica = p.OID.String()
		}
	}
	// O certificado que assinou tem de ser o declarado nos atributos assinados.
	certDeclarado := true
	if v, ok := attrs[oidCertAssinante.String()]; ok {
		imp := sha256.Sum256(cert.Raw)
		certDeclarado = bytes.Contains(v, imp[:])
	}
	var alg x509.SignatureAlgorithm
	switch cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if algAssin.Algorithm.Equal(oidRSA) || algAssin.Algorithm.Equal(oidRSASHA256) {
			alg = x509.SHA256WithRSA
		}
	case *ecdsa.PublicKey:
		if algAssin.Algorithm.Equal(oidECDSASHA256) {
			alg = x509.ECDSAWithSHA256
		}
	}
	if alg == x509.UnknownSignatureAlgorithm {
		return nil, fmt.Errorf("algoritmo de assinatura não suportado (%s)", algAssin.Algorithm)
	}
	assinados := bruto(asn1.ClassUniversal, asn1.TagSet, true, si[3].Bytes)
	r.AssinaturaOK = certDeclarado && cert.CheckSignature(alg, assinados, valor) == nil

	// Carimbo do tempo embutido: prova que a assinatura existia naquele instante.
	quando := time.Now()
	for _, p := range si[6:] {
		if !contexto(p, 1) {
			continue
		}
		if na, err := atributos(p.Bytes); err == nil {
			if token, ok := na[oidCarimboAssin.String()]; ok {
				hv := sha256.Sum256(valor)
				info, err := LerCarimbo(token)
				switch {
				case err != nil:
					r.ErroCarimbo = err.Error()
				case !info.ConfereCom(hv[:]):
					r.ErroCarimbo = "o carimbo do tempo não corresponde a esta assinatura"
				default:
					r.Carimbo = info
					quando = info.Horario
				}
			}
		}
	}
	if r.Carimbo == nil && !r.DeclaradoEm.IsZero() {
		quando = r.DeclaradoEm
	}
	if raizes == nil || raizes.Equal(x509.NewCertPool()) {
		r.ErroCadeia = "nenhuma autoridade raiz confiável foi informada; a cadeia não foi conferida"
		return r, nil
	}
	inter := x509.NewCertPool()
	for _, c := range certs {
		if c != cert {
			inter.AddCert(c)
		}
	}
	// A extensão de políticas da ICP-Brasil é crítica em alguns certificados e
	// o Go não a interpreta: é tratada aqui (só conferimos a cadeia e o prazo).
	semCriticas := *cert
	semCriticas.UnhandledCriticalExtensions = nil
	cadeias, err := semCriticas.Verify(x509.VerifyOptions{Roots: raizes, Intermediates: inter, CurrentTime: quando,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		r.ErroCadeia = err.Error()
		return r, nil
	}
	r.CadeiaOK = true
	if c := cadeias[0]; len(c) > 0 {
		r.Raiz = c[len(c)-1].Subject.CommonName
	}
	return r, nil
}

// Raizes devolve as autoridades raiz em que a verificação confia: as
// embutidas (AC Raiz da ICP-Brasil, na pasta raizes/) e, se "extra" não for
// vazio, as de um arquivo PEM ou de uma pasta com arquivos .pem, .crt ou .cer.
// O segundo valor é quantos certificados entraram.
func Raizes(extra string) (*x509.CertPool, int, error) {
	pool := x509.NewCertPool()
	n := 0
	acrescentar := func(b []byte) {
		for len(b) > 0 {
			var bl *pem.Block
			if bl, b = pem.Decode(b); bl == nil {
				break
			}
			if c, err := x509.ParseCertificate(bl.Bytes); err == nil && bl.Type == "CERTIFICATE" {
				pool.AddCert(c)
				n++
			}
		}
	}
	lerArquivo := func(p string) error {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if c, err := x509.ParseCertificate(b); err == nil { // DER
			pool.AddCert(c)
			n++
			return nil
		}
		acrescentar(b)
		return nil
	}
	es, _ := raizesEmbutidas.ReadDir("raizes")
	for _, e := range es {
		if strings.HasSuffix(e.Name(), ".pem") {
			b, _ := raizesEmbutidas.ReadFile("raizes/" + e.Name())
			acrescentar(b)
		}
	}
	if extra == "" {
		return pool, n, nil
	}
	antes := n
	st, err := os.Stat(extra)
	if err != nil {
		return nil, 0, err
	}
	if !st.IsDir() {
		err = lerArquivo(extra)
	} else {
		var ds []os.DirEntry
		if ds, err = os.ReadDir(extra); err == nil {
			for _, d := range ds {
				switch strings.ToLower(filepath.Ext(d.Name())) {
				case ".pem", ".crt", ".cer":
					if err = lerArquivo(filepath.Join(extra, d.Name())); err != nil {
						return nil, 0, err
					}
				}
			}
		}
	}
	if err != nil {
		return nil, 0, err
	}
	if n == antes {
		return nil, 0, fmt.Errorf("%s: nenhum certificado encontrado", extra)
	}
	return pool, n, nil
}

// AssinarPacoteICP grava <pacote>.p7s: a assinatura CMS destacada do arquivo.
func AssinarPacoteICP(pacote string, c *Certificado, op OpcoesICP) error {
	sum, _, err := evidence.HashFile(pacote)
	if err != nil {
		return err
	}
	resumo, _ := hex.DecodeString(sum)
	if op.Politica == nil {
		op.Politica = PoliticaPadrao(c, false)
	}
	cms, err := AssinarCMS(resumo, c, op)
	if err != nil {
		return err
	}
	return os.WriteFile(pacote+ArquivoICP, cms, 0o640)
}

// VerificarPacoteICP confere <pacote>.p7s. Devolve os.ErrNotExist se o pacote
// não tem essa assinatura.
func VerificarPacoteICP(pacote string, raizes *x509.CertPool) (*ResultadoICP, error) {
	cms, err := os.ReadFile(pacote + ArquivoICP)
	if err != nil {
		return nil, err
	}
	sum, _, err := evidence.HashFile(pacote)
	if err != nil {
		return nil, err
	}
	resumo, _ := hex.DecodeString(sum)
	return VerificarCMS(cms, resumo, raizes)
}
