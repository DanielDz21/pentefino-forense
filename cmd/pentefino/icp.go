package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/assinatura"
)

// variavelSenhaCert é de onde vem a senha do certificado: nunca da linha de
// comando, que fica no histórico e na lista de processos.
const variavelSenhaCert = "PENTEFINO_SENHA_CERT"

const descCertificado = "certificado digital A1 (.pfx ou .p12, ICP-Brasil): assina também com ele; a senha vem da variável de ambiente " + variavelSenhaCert

// lerCertificadoICP abre o .pfx com a senha da variável de ambiente.
func lerCertificadoICP(arquivo string) (*assinatura.Certificado, error) {
	senha, definida := os.LookupEnv(variavelSenhaCert)
	if !definida {
		return nil, fmt.Errorf("-certificado: defina a senha do certificado na variável de ambiente %s", variavelSenhaCert)
	}
	c, err := assinatura.LerCertificado(arquivo, senha)
	if err != nil {
		return nil, fmt.Errorf("-certificado: %w", err)
	}
	if agora := time.Now(); agora.After(c.Cert.NotAfter) || agora.Before(c.Cert.NotBefore) {
		return nil, fmt.Errorf("-certificado: o certificado de %s está fora da validade (vale de %s a %s)", c.Titular(),
			c.Cert.NotBefore.Format("02/01/2006"), c.Cert.NotAfter.Format("02/01/2006"))
	}
	return c, nil
}

func tsaEscolhida(tsa string) string {
	if tsa == "padrao" || tsa == "padrão" {
		return tsaPadrao
	}
	return tsa
}

// signICP grava <pacote>.p7s, a assinatura CMS destacada com o certificado.
func signICP(pacote string, c *assinatura.Certificado, tsa string) error {
	if err := assinatura.AssinarPacoteICP(pacote, c, assinatura.OpcoesICP{TSA: tsaEscolhida(tsa)}); err != nil {
		return err
	}
	fmt.Printf("assinatura com certificado digital: %s%s (CAdES, titular %s)\n", pacote, assinatura.ArquivoICP, c.Titular())
	return nil
}

// signPDF assina um PDF (PAdES) e grava em "destino".
func signPDF(origem, destino string, c *assinatura.Certificado, tsa string) error {
	doc, err := os.ReadFile(origem)
	if err != nil {
		return err
	}
	assinado, err := assinatura.AssinarPDF(doc, c, "Responsável pelo documento", assinatura.OpcoesICP{TSA: tsaEscolhida(tsa)})
	if err != nil {
		return err
	}
	if err := os.WriteFile(destino, assinado, 0o640); err != nil {
		return err
	}
	fmt.Printf("PDF assinado com certificado digital: %s (PAdES, titular %s)\n", destino, c.Titular())
	return nil
}

// certAnalise, quando preenchido por "coletar" ou "analisar", faz o
// relatorio_tecnico.pdf sair assinado.
var (
	certAnalise *assinatura.Certificado
	tsaAnalise  string
)

func assinarRelatorioTecnico(pastaAnalise string) {
	if certAnalise == nil {
		return
	}
	arq := filepath.Join(pastaAnalise, "relatorio_tecnico.pdf")
	if _, err := os.Stat(arq); err != nil {
		return
	}
	if err := signPDF(arq, arq, certAnalise, tsaAnalise); err != nil {
		fmt.Fprintln(os.Stderr, "aviso: o relatório técnico não foi assinado:", err)
	}
}

// relatarICP escreve o resultado da conferência e diz se ela reprovou.
func relatarICP(rotulo string, r *assinatura.ResultadoICP, err error) (reprovou bool) {
	if err != nil {
		fmt.Printf("%s: ERRO %v\n", rotulo, err)
		return true
	}
	quem := fmt.Sprintf("%s, certificado emitido por %s (série %s)", r.Titular, r.Emissor, r.Serial)
	switch {
	case !r.ResumoOK:
		fmt.Printf("%s: INVÁLIDA, o conteúdo não é o que foi assinado por %s\n", rotulo, r.Titular)
		return true
	case !r.AssinaturaOK:
		fmt.Printf("%s: INVÁLIDA, a assinatura não confere com o certificado de %s\n", rotulo, r.Titular)
		return true
	case r.CadeiaOK:
		tipo := "cadeia conferida até " + r.Raiz
		if !r.ICPBrasil {
			tipo += "; o certificado não declara política da ICP-Brasil"
		}
		fmt.Printf("%s: válida, de %s; %s\n", rotulo, quem, tipo)
	case strings.Contains(r.ErroCadeia, "não foi conferida"):
		fmt.Printf("%s: confere com o certificado de %s, mas a CADEIA NÃO FOI CONFERIDA: informe as autoridades raiz com -raizes\n", rotulo, quem)
	default:
		fmt.Printf("%s: assinada por %s, mas o certificado NÃO chega a uma autoridade confiável: %s\n", rotulo, quem, r.ErroCadeia)
		reprovou = true
	}
	switch {
	case r.Carimbo != nil:
		fmt.Printf("  carimbo do tempo embutido: a assinatura existia em %s UTC (série %s); a cadeia da autoridade de carimbo não é conferida aqui\n", r.Carimbo.Horario.Format(time.RFC3339), r.Carimbo.Serial)
	case r.ErroCarimbo != "":
		fmt.Println("  carimbo do tempo embutido: INVÁLIDO:", r.ErroCarimbo)
		reprovou = true
	case !r.DeclaradoEm.IsZero():
		fmt.Printf("  horário declarado por quem assinou (sem carimbo do tempo): %s UTC\n", r.DeclaradoEm.Format(time.RFC3339))
	}
	fmt.Println("  a revogação do certificado não é consultada: confira na autoridade certificadora se for preciso")
	return reprovou
}

// verificarPDF confere a assinatura de um PDF solto.
func verificarPDF(arquivo, raizes string) error {
	doc, err := os.ReadFile(arquivo)
	if err != nil {
		return err
	}
	pool, _, err := assinatura.Raizes(raizes)
	if err != nil {
		return fmt.Errorf("-raizes: %w", err)
	}
	r, tudo, err := assinatura.VerificarPDF(doc, pool)
	if errors.Is(err, assinatura.ErrSemAssinatura) {
		return err
	}
	reprovou := relatarICP("assinatura do PDF", r, err)
	if err == nil && !tudo {
		fmt.Println("  ATENÇÃO: o arquivo recebeu conteúdo depois da assinatura; a assinatura cobre só a parte anterior")
		reprovou = true
	}
	if reprovou {
		return fmt.Errorf("a verificação da assinatura do PDF falhou")
	}
	fmt.Println("RESULTADO: assinatura do PDF confere")
	return nil
}
