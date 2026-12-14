package main

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/collector"
)

func TestAssistentePerguntas(t *testing.T) {
	perfis, err := collector.CarregarPerfis("")
	if err != nil {
		t.Fatal(err)
	}
	ops := opcoesAssistente(perfis)
	if ops[0].Perfil != "ransomware" || ops[len(ops)-2].Perfil != "rapido" || ops[len(ops)-1].Perfil != "completo" {
		t.Fatalf("ordem das opções: %+v", ops)
	}
	for _, o := range ops {
		if o.Rotulo == "" {
			t.Errorf("opção sem rótulo: %+v", o)
		}
		if _, _, err := resolverPerfil(o.Perfil, ""); err != nil {
			t.Errorf("perfil %q não existe: %v", o.Perfil, err)
		}
	}
	pasta := t.TempDir()
	agora := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	// resposta inválida, depois a 1ª opção; nome vazio, depois o nome; caso e pasta no padrão
	// A última linha responde "usar essa pasta mesmo assim?", que só aparece no Windows,
	// quando a pasta temporária fica no disco do sistema.
	entrada := "abc\n99\n1\n\nAna Souza\n\n\ns\n"
	var saida bytes.Buffer
	c := &conversa{in: bufio.NewReader(strings.NewReader(entrada)), out: &saida}
	r, err := perguntar(c, respostasAssistente{}, perfis, "SRV WEB/01", pasta, agora)
	if err != nil {
		t.Fatal(err)
	}
	quer := respostasAssistente{Perfil: "ransomware", Caso: "INC-20270115-SRV-WEB-01", Responsavel: "Ana Souza", Saida: pasta}
	if r != quer {
		t.Errorf("respostas %+v, esperado %+v", r, quer)
	}
	if !reflect.DeepEqual(r.argumentos(), []string{"-perfil", "ransomware", "-caso", "INC-20270115-SRV-WEB-01", "-responsavel", "Ana Souza", "-saida", pasta}) {
		t.Errorf("argumentos: %v", r.argumentos())
	}
	for _, trecho := range []string{"O que aconteceu?", "Não entendi", "Esta resposta é necessária", "pedido de resgate"} {
		if !strings.Contains(saida.String(), trecho) {
			t.Errorf("faltou %q na conversa", trecho)
		}
	}

	// respostas já dadas por opção não são perguntadas de novo
	c = &conversa{in: bufio.NewReader(strings.NewReader("")), out: &saida}
	if r2, err := perguntar(c, quer, perfis, "h", pasta, agora); err != nil || r2 != quer {
		t.Errorf("com tudo respondido: %+v %v", r2, err)
	}
	// entrada que acaba no meio: erro próprio, sem laço infinito
	c = &conversa{in: bufio.NewReader(strings.NewReader("2\n")), out: &saida}
	if _, err := perguntar(c, respostasAssistente{}, perfis, "h", pasta, agora); !errors.Is(err, errSemResposta) {
		t.Errorf("entrada interrompida: %v", err)
	}
}

func TestRelatorioDaColeta(t *testing.T) {
	saida := t.TempDir()
	for _, n := range []string{"h_INC-1_20270101T000000Z_analise", "h_INC-1_20270102T000000Z_analise", "h_OUTRO_20270103T000000Z_analise"} {
		p := filepath.Join(saida, n)
		os.MkdirAll(p, 0o755)
		os.WriteFile(filepath.Join(p, "achados.json"), []byte(`{"veredito":"`+n+`"}`), 0o644)
		os.WriteFile(filepath.Join(p, "relatorio.html"), []byte("<html>"), 0o644)
	}
	rel, ver := relatorioDaColeta(saida, "INC-1")
	if !strings.Contains(rel, "20270102") || !strings.Contains(ver, "20270102") {
		t.Errorf("relatório %q, veredito %q", rel, ver)
	}
	if rel, ver := relatorioDaColeta(saida, "NAO-HA"); rel != "" || ver != "" {
		t.Errorf("caso inexistente: %q %q", rel, ver)
	}
}
