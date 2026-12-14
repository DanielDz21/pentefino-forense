package analysis

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/reputacao"
)

var hashA, hashB = strings.Repeat("a1", 32), strings.Repeat("b2", 32)

// coleta com dois processos de executável apagado em /tmp, cada um com seu hash
func coletaDoisProcessos(t *testing.T) string {
	return coletaFalsa(t, "fp", map[string]string{
		"processos/processos_proc.csv": procHdr +
			"100,1,agente,0,2027-01-02T10:00:00Z,/tmp/.x/agente,true," + hashA + ",/tmp/.x/agente --servico,/\n" +
			"200,1,minerd,0,2027-01-02T11:00:00Z,/tmp/.y/minerd,true," + hashB + ",/tmp/.y/minerd -o pool,/\n",
	})
}

func achadosDe(r *Resultado, regra string) (as []Achado) {
	for _, a := range r.Achados {
		if a.Regra == regra {
			as = append(as, a)
		}
	}
	return as
}

func TestExcecoesTiramDoRiscoMasNaoSomem(t *testing.T) {
	dir := coletaDoisProcessos(t)
	sem, err := Analisar(dir, Opcoes{}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(achadosDe(sem, "lnx.processo.exe_apagado")); n != 2 {
		t.Fatalf("esperava 2 achados de executável apagado, veio %d", n)
	}
	arq := filepath.Join(t.TempDir(), "excecoes.yaml")
	os.WriteFile(arq, []byte(`excecoes:
  - regra: lnx.processo.exe_apagado
    quando: { contem: '/tmp/.x/agente' }
    motivo: 'Agente de backup, chamado 1234'
    autor: 'Ana'
    validade: 2027-06-30
  - regra: lnx.processo.exe_apagado
    quando: { contem: '/tmp/.y/minerd' }
    maquinas: ['outra-*']
    motivo: 'não vale nesta máquina'
    autor: 'Ana'
  - regra: lnx.processo.*
    quando: { regex: 'minerd' }
    motivo: 'vencida'
    autor: 'Ana'
    validade: 2026-01-01
`), 0o644)
	agora := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	com, err := Analisar(dir, Opcoes{Excecoes: arq, Agora: agora}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	if len(com.Aceitos) == 0 {
		t.Fatal("nenhum achado aceito")
	}
	for _, a := range com.Aceitos {
		if !strings.Contains(a.Achado.Titulo+a.Achado.Evidencias[0].Trecho, "agente") || a.Motivo == "" || a.Autor != "Ana" || a.Indice != 0 {
			t.Errorf("aceito inesperado: %+v", a)
		}
	}
	for _, a := range com.Achados {
		if strings.Contains(a.Titulo, "agente") {
			t.Errorf("achado aceito continuou na lista: %s", a.Titulo)
		}
	}
	if n := len(achadosDe(com, "lnx.processo.exe_apagado")); n != 1 {
		t.Errorf("o minerd deveria continuar (exceção de outra máquina e exceção vencida): %d", n)
	}
	if com.Risco.Pontuacao >= sem.Risco.Pontuacao {
		t.Errorf("a nota de risco deveria cair: %d -> %d", sem.Risco.Pontuacao, com.Risco.Pontuacao)
	}
	vencida := false
	for _, av := range com.Avisos {
		vencida = vencida || strings.Contains(av, "Exceção vencida em 2026-01-01")
	}
	if !vencida {
		t.Errorf("faltou o aviso da exceção vencida: %v", com.Avisos)
	}
	var html bytes.Buffer
	if err := com.HTML(&html); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html.String(), "Achados aceitos pela equipe (") || !strings.Contains(html.String(), "Agente de backup, chamado 1234") {
		t.Error("o relatório não mostra os achados aceitos")
	}
	// no último dia da validade ainda vale; no dia seguinte, não
	for dia, quer := range map[string]bool{"2027-06-30T23:00:00Z": true, "2027-07-01T00:00:01Z": false} {
		quando, _ := time.Parse(time.RFC3339, dia)
		r, err := Analisar(dir, Opcoes{Excecoes: arq, Agora: quando}, "teste")
		if err != nil {
			t.Fatal(err)
		}
		if (len(r.Aceitos) > 0) != quer {
			t.Errorf("em %s: aceitos=%d, esperado aceitar=%v", dia, len(r.Aceitos), quer)
		}
	}
}

func TestExcecoesValidacao(t *testing.T) {
	base := "motivo: m\n    autor: a\n"
	casos := map[string]string{
		"falta 'regra'":       "excecoes:\n  - quando: { contem: 'abcd' }\n    " + base,
		"'regra' inválida":    "excecoes:\n  - regra: '*'\n    quando: { contem: 'abcd' }\n    " + base,
		"exatamente um":       "excecoes:\n  - regra: lnx.x\n    " + base,
		"exatamente um entre": "excecoes:\n  - regra: lnx.x\n    quando: { contem: 'abcd', regex: 'x' }\n    " + base,
		"curto demais":        "excecoes:\n  - regra: lnx.x\n    quando: { contem: 'ab' }\n    " + base,
		"regex' inválida":     "excecoes:\n  - regra: lnx.x\n    quando: { regex: '(' }\n    " + base,
		"falta 'motivo'":      "excecoes:\n  - regra: lnx.x\n    quando: { contem: 'abcd' }\n    autor: a\n",
		"falta 'autor'":       "excecoes:\n  - regra: lnx.x\n    quando: { contem: 'abcd' }\n    motivo: m\n",
		"AAAA-MM-DD":          "excecoes:\n  - regra: lnx.x\n    quando: { contem: 'abcd' }\n    validade: amanhã\n    " + base,
		"padrão inválido":     "excecoes:\n  - regra: lnx.x\n    quando: { contem: 'abcd' }\n    maquinas: ['[']\n    " + base,
		"field severidade":    "excecoes:\n  - regra: lnx.x\n    quando: { contem: 'abcd' }\n    severidade: baixa\n    " + base,
	}
	for quer, doc := range casos {
		if _, err := lerExcecoes([]byte(doc)); err == nil || !strings.Contains(err.Error(), quer) {
			t.Errorf("esperava erro com %q, veio: %v", quer, err)
		}
	}
	if exs, err := lerExcecoes([]byte("excecoes:\n  - regra: sigma.*\n    quando: { regex: '(?i)backup' }\n    " + base)); err != nil || len(exs) != 1 {
		t.Errorf("exceção válida recusada: %v", err)
	}
}

// Indicador de comprometimento e arquivo apontado como malicioso não são
// aceitos por exceção.
func TestExcecaoNaoAceitaIOCNemMalicioso(t *testing.T) {
	exs, err := lerExcecoes([]byte("excecoes:\n  - regra: ioc.*\n    quando: { contem: 'teste' }\n    motivo: m\n    autor: a\n  - regra: lnx.*\n    quando: { contem: 'teste' }\n    motivo: m\n    autor: a\n"))
	if err != nil {
		t.Fatal(err)
	}
	as := []Achado{
		{Regra: "ioc.hash", Titulo: "teste"},
		{Regra: "lnx.x", Titulo: "teste", Malicioso: true},
		{Regra: "lnx.x", Titulo: "teste"},
	}
	ficam, aceitos, _ := AplicarExcecoes(as, exs, "h", time.Now())
	if len(ficam) != 2 || len(aceitos) != 1 {
		t.Errorf("ficam %d, aceitos %d", len(ficam), len(aceitos))
	}
}

func FuzzExcecoes(f *testing.F) {
	f.Add([]byte("excecoes:\n  - regra: lnx.x\n    quando: { contem: 'abcd' }\n    motivo: m\n    autor: a\n"), "título abcd")
	f.Add([]byte("excecoes:\n  - regra: a.*\n    quando: { regex: '(a+)+$' }\n    maquinas: ['s*']\n    motivo: m\n    autor: a\n    validade: 2027-01-01\n"), "aaaa")
	f.Fuzz(func(t *testing.T, doc []byte, titulo string) {
		exs, err := lerExcecoes(doc)
		if err != nil {
			return
		}
		AplicarExcecoes([]Achado{{Regra: "lnx.x", Titulo: titulo, Evidencias: []Evidencia{{Arquivo: "a", Trecho: titulo}}}}, exs, "srv01", time.Now())
	})
}

type fonteFalsa struct {
	respostas map[string]reputacao.Resposta
	pedidos   []string
	erro      error
}

func (f *fonteFalsa) Nome() string { return "falsa" }
func (f *fonteFalsa) Consultar(_ context.Context, h string) (reputacao.Resposta, error) {
	f.pedidos = append(f.pedidos, h)
	if f.erro != nil {
		return reputacao.Resposta{}, f.erro
	}
	return f.respostas[h], nil
}

func TestHashesConhecidosEReputacao(t *testing.T) {
	dir := coletaDoisProcessos(t)
	lista := filepath.Join(t.TempDir(), "bons.txt")
	os.WriteFile(lista, []byte("# imagem padrão\n"+hashA+"  agente\n"), 0o644)
	fonte := &fonteFalsa{respostas: map[string]reputacao.Resposta{hashB: {Encontrado: true, Malicioso: true, Resumo: "apontado como malicioso por 41 de 70 motores"}}}
	cache := filepath.Join(t.TempDir(), "cache.json")
	r, err := Analisar(dir, Opcoes{HashesBons: lista, ReputacaoFonte: fonte, ReputacaoCache: cache}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	var agente, minerd *Achado
	for i, a := range r.Achados {
		if a.Regra != "lnx.processo.exe_apagado" {
			continue
		}
		if strings.Contains(a.Titulo, "agente") {
			agente = &r.Achados[i]
		} else {
			minerd = &r.Achados[i]
		}
	}
	if agente == nil || minerd == nil {
		t.Fatalf("achados: %+v", r.Achados)
	}
	if !agente.Conhecido || agente.Severidade != Alta || len(agente.Hashes) != 1 || !strings.Contains(agente.Explicacao, "hashes conhecidos") {
		t.Errorf("agente deveria descer de crítica para alta: %+v", agente)
	}
	if !minerd.Malicioso || minerd.Severidade != Critica || !strings.Contains(minerd.Explicacao, "41 de 70 motores") {
		t.Errorf("minerd: %+v", minerd)
	}
	// o que a equipe conhece não é perguntado a terceiros
	if len(fonte.pedidos) != 1 || fonte.pedidos[0] != hashB {
		t.Errorf("hashes enviados ao serviço: %v", fonte.pedidos)
	}
	if r.Reputacao == nil || r.Reputacao.Consultados != 1 || r.Reputacao.Maliciosos != 1 {
		t.Errorf("resumo: %+v", r.Reputacao)
	}
	var html bytes.Buffer
	r.HTML(&html)
	if !strings.Contains(html.String(), "Só os hashes (SHA-256) foram enviados") {
		t.Error("o relatório não registra a consulta de reputação")
	}
	// segunda análise: responde do cache, sem nova consulta
	fonte.pedidos = nil
	r2, err := Analisar(dir, Opcoes{ReputacaoFonte: fonte, ReputacaoCache: cache, ReputacaoMax: 1}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	if r2.Reputacao.DoCache != 1 || len(fonte.pedidos) != 1 || r2.Reputacao.Pulados != 0 {
		t.Errorf("cache: %+v, pedidos %v", r2.Reputacao, fonte.pedidos)
	}
	// serviço fora do ar: a análise termina, com aviso
	r3, err := Analisar(dir, Opcoes{ReputacaoFonte: &fonteFalsa{erro: errors.New("sem rede")}, ReputacaoCache: filepath.Join(t.TempDir(), "c.json")}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	aviso := false
	for _, av := range r3.Avisos {
		aviso = aviso || strings.Contains(av, "interrompida: sem rede")
	}
	if !aviso || len(achadosDe(r3, "lnx.processo.exe_apagado")) != 2 {
		t.Errorf("falha de rede deveria virar aviso: %v", r3.Avisos)
	}
	// lista malformada é erro, não é ignorada
	os.WriteFile(lista, []byte("não é hash\n"), 0o644)
	if _, err := Analisar(dir, Opcoes{HashesBons: lista}, "teste"); err == nil {
		t.Error("lista de hashes inválida deveria dar erro")
	}
	// hashes de uma coleta limpa
	hs, err := HashesDaColeta(dir)
	if err != nil || len(hs) < 2 {
		t.Errorf("HashesDaColeta: %v %v", hs, err)
	}
}
