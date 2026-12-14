package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/DanielDz21/pentefino-forense/internal/analysis"
)

// Opções que controlam falso positivo: exceções da equipe, hashes conhecidos
// e, só onde a rede é aceitável, consulta de reputação.
type flagsFalsoPositivo struct {
	excecoes, bons, reputacao, cache *string
	max                              *int
}

func registrarFalsoPositivo(fs *flag.FlagSet, comRede bool) *flagsFalsoPositivo {
	f := &flagsFalsoPositivo{
		excecoes: fs.String("excecoes", "", "arquivo de exceções da equipe (.yaml): achados já investigados e aceitos, que saem da nota de risco e ficam listados à parte; formato em docs/REPUTACAO.md"),
		bons:     fs.String("hashes-bons", "", "arquivo ou pasta (*.txt) com SHA-256 de arquivos conhecidos da equipe; achado só com arquivos conhecidos desce um nível (gere com \"pentefino hashes -de\")"),
	}
	if comRede {
		f.reputacao = fs.String("reputacao", "", "consulta os hashes dos achados num serviço: virustotal ou malwarebazaar. Envia só o hash, nunca o arquivo; a chave vem da variável PENTEFINO_VT_CHAVE ou PENTEFINO_MB_CHAVE")
		f.cache = fs.String("reputacao-cache", "", "arquivo de cache das consultas (padrão: pasta de cache do usuário)")
		f.max = fs.Int("reputacao-max", 50, "máximo de consultas ao serviço por análise")
	}
	return f
}

func (f *flagsFalsoPositivo) aplicar(op *analysis.Opcoes) {
	op.Excecoes, op.HashesBons = *f.excecoes, *f.bons
	if f.reputacao != nil {
		op.Reputacao, op.ReputacaoCache, op.ReputacaoMax = *f.reputacao, *f.cache, *f.max
	}
}

// cmdExcecoes valida o arquivo de exceções e, com -testar, mostra o que cada
// exceção aceitaria numa coleta e quais não casaram com nada.
func cmdExcecoes(args []string) error {
	fs := flag.NewFlagSet("excecoes", flag.ExitOnError)
	validar := fs.String("validar", "", "arquivo de exceções (.yaml)")
	testar := fs.String("testar", "", "coleta (.zip ou pasta) em que aplicar as exceções")
	_ = fs.Parse(args)
	if *validar == "" {
		fs.Usage()
		return fmt.Errorf("informe -validar <arquivo>")
	}
	exs, err := analysis.CarregarExcecoes(*validar)
	if err != nil {
		return err
	}
	fmt.Printf("%d exceção(ões) válida(s) em %s\n", len(exs), *validar)
	if *testar == "" {
		for _, e := range exs {
			validade := "sem validade"
			if e.Validade != "" {
				validade = "até " + e.Validade
			}
			fmt.Printf("  %-40s %-16s %s (%s)\n", e.Regra, validade, e.Motivo, e.Autor)
		}
		return nil
	}
	r, err := analysis.Analisar(*testar, analysis.Opcoes{Excecoes: *validar}, version)
	if err != nil {
		return err
	}
	usos := make([]int, len(exs))
	fmt.Printf("%d achado(s) aceito(s) em %s; %d continuam no relatório\n", len(r.Aceitos), *testar, len(r.Achados))
	for _, a := range r.Aceitos {
		usos[a.Indice]++
		fmt.Printf("\n[%s] %s  (%s)\n    aceito por: %s (%s)\n", a.Achado.Severidade, a.Achado.Titulo, a.Achado.Regra, a.Motivo, a.Autor)
	}
	for i, e := range exs {
		if usos[i] == 0 {
			fmt.Printf("\nsem uso nesta coleta: %s | %s\n", e.Regra, strings.TrimSpace(e.Quando.Contem+e.Quando.Regex))
		}
	}
	for _, av := range r.Avisos {
		if strings.HasPrefix(av, "Exceção vencida") {
			fmt.Println("\n" + av)
		}
	}
	return nil
}

// cmdHashes gera a lista de hashes conhecidos a partir da coleta de uma
// máquina limpa (a imagem padrão da equipe).
func cmdHashes(args []string) error {
	fs := flag.NewFlagSet("hashes", flag.ExitOnError)
	de := fs.String("de", "", "coleta (.zip ou pasta) de uma máquina limpa")
	saida := fs.String("saida", "", "arquivo a gravar (padrão: saída padrão)")
	_ = fs.Parse(args)
	if *de == "" {
		fs.Usage()
		return fmt.Errorf("informe -de <coleta de uma máquina limpa>")
	}
	hs, err := analysis.HashesDaColeta(*de)
	if err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Hashes conhecidos (SHA-256), gerados por \"pentefino hashes\" a partir de %s\n", *de)
	b.WriteString("# Só use coleta de máquina sabidamente limpa: o que entra aqui tem a prioridade reduzida nas análises.\n")
	for _, h := range hs {
		b.WriteString(h + "\n")
	}
	if *saida == "" {
		_, err = os.Stdout.WriteString(b.String())
		return err
	}
	if err := os.WriteFile(*saida, []byte(b.String()), 0o640); err != nil {
		return err
	}
	fmt.Printf("%d hash(es) gravado(s) em %s\n", len(hs), *saida)
	return nil
}
