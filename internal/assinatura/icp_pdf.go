package assinatura

import (
	"crypto/x509"
	"errors"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/pdf"
)

// AssinarPDF devolve o PDF com uma assinatura PAdES (CAdES destacado dentro
// do arquivo) feita com o certificado. Com op.TSA, o carimbo do tempo vai
// embutido na assinatura.
func AssinarPDF(doc []byte, c *Certificado, motivo string, op OpcoesICP) ([]byte, error) {
	quando := op.Quando
	if quando.IsZero() {
		quando = time.Now()
	}
	op.Quando, op.SemHorario = quando, true // no PAdES o horário vai no dicionário do PDF
	if op.Politica == nil {
		op.Politica = PoliticaPadrao(c, true)
	}
	return pdf.Assinar(doc, pdf.OpcoesAssinatura{Nome: c.Titular(), Motivo: motivo, Quando: quando}, func(resumo []byte) ([]byte, error) {
		return AssinarCMS(resumo, c, op)
	})
}

// ErrSemAssinatura indica um PDF que não tem assinatura.
var ErrSemAssinatura = errors.New("o PDF não tem assinatura digital")

// VerificarPDF confere a assinatura de um PDF. O segundo valor diz se a
// assinatura cobre o arquivo inteiro: se não cobre, algo foi acrescentado
// depois de assinar.
func VerificarPDF(doc []byte, raizes *x509.CertPool) (*ResultadoICP, bool, error) {
	a, err := pdf.LerAssinatura(doc)
	if err != nil {
		return nil, false, err
	}
	if a == nil {
		return nil, false, ErrSemAssinatura
	}
	r, err := VerificarCMS(a.CMS, a.Resumo, raizes)
	return r, a.CobreTudo, err
}
