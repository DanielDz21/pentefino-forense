package parecer

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Nomes dos arquivos gravados na pasta da análise.
const (
	ArquivoParecer  = "parecer.md"
	ArquivoEnviado  = "parecer_enviado.txt"
	ArquivoApelidos = "parecer_apelidos.json"
)

// Opcoes do comando explicar.
type Opcoes struct {
	Pasta      string   // pasta da análise (tem achados.json)
	Ocultar    []string // termos da equipe que não podem sair
	SemTrechos bool     // não enviar trecho de evidência
	Agora      time.Time
}

// Preparado é o resumo pronto, antes de qualquer envio.
type Preparado struct {
	Resumo  *Resumo
	Enviado string // exatamente o que o modelo recebe
	pasta   string
	agora   time.Time
}

// Preparar lê a análise, monta o resumo com apelidos e grava, na pasta da
// análise, o texto que seria enviado e a tabela de volta. Não usa a rede.
func Preparar(op Opcoes) (*Preparado, error) {
	a, err := lerAnalise(op.Pasta)
	if err != nil {
		return nil, err
	}
	r, err := montarResumo(a, op.Ocultar, !op.SemTrechos)
	if err != nil {
		return nil, err
	}
	p := &Preparado{Resumo: r, pasta: op.Pasta, agora: op.Agora}
	if p.agora.IsZero() {
		p.agora = time.Now()
	}
	p.Enviado = "=== instruções ===\n" + Instrucoes + "\n\n=== pedido ===\n" + r.Pedido() + "\n"
	if err := os.WriteFile(filepath.Join(op.Pasta, ArquivoEnviado), []byte(p.Enviado), 0o644); err != nil {
		return nil, err
	}
	tabela, _ := json.MarshalIndent(r.Apelidos.Tabela(), "", "  ")
	if err := os.WriteFile(filepath.Join(op.Pasta, ArquivoApelidos), append(tabela, '\n'), 0o600); err != nil {
		return nil, err
	}
	return p, nil
}

// Explicar envia o resumo ao modelo e grava o parecer, com os nomes reais de
// volta e marcado como texto gerado.
func (p *Preparado) Explicar(ctx context.Context, m Modelo) (string, error) {
	texto, modelo, err := m.Gerar(ctx, Instrucoes, p.Resumo.Pedido())
	if err != nil {
		return "", err
	}
	r := p.Resumo
	var b strings.Builder
	b.WriteString("# Parecer gerado por modelo de linguagem\n\n")
	fmt.Fprintf(&b, "> **Texto gerado automaticamente** pelo modelo `%s` (%s) em %s. É uma leitura dos achados da triagem, não uma conclusão pericial: confira cada ponto no relatório antes de agir ou de citar.\n>\n",
		modelo, m.Destino(), p.agora.UTC().Format("02/01/2006 15:04 UTC"))
	fmt.Fprintf(&b, "> O modelo recebeu só o resumo que está em `%s`: %d indício(s), %s, com %d nome(s), endereço(s) e caminho(s) trocados por apelidos. Nenhum arquivo da coleta foi enviado. Os nomes reais abaixo foram postos de volta nesta máquina, pela tabela em `%s`.\n",
		ArquivoEnviado, r.Passos, map[bool]string{true: "com um trecho de evidência por indício", false: "sem trechos de evidência"}[r.Trechos], r.Apelidos.Total(), ArquivoApelidos)
	if r.DeFora > 0 {
		fmt.Fprintf(&b, ">\n> Atenção: %d indício(s) não couberam no resumo e não foram considerados.\n", r.DeFora)
	}
	b.WriteString("\n")
	b.WriteString(strings.TrimSpace(r.Apelidos.Voltar(texto)))
	b.WriteString("\n")
	arq := filepath.Join(p.pasta, ArquivoParecer)
	return arq, os.WriteFile(arq, []byte(b.String()), 0o644)
}
