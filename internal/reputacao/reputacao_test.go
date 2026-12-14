package reputacao

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var h1, h2, h3 = strings.Repeat("11", 32), strings.Repeat("22", 32), strings.Repeat("33", 32)

func TestVirusTotal(t *testing.T) {
	var caminhos []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caminhos = append(caminhos, r.Method+" "+r.URL.Path)
		if r.Header.Get("x-apikey") != "chave" {
			w.WriteHeader(401)
			return
		}
		if r.ContentLength > 0 {
			t.Error("a consulta não deve enviar corpo")
		}
		switch strings.TrimPrefix(r.URL.Path, "/files/") {
		case h1:
			w.Write([]byte(`{"data":{"attributes":{"last_analysis_stats":{"malicious":41,"suspicious":1,"undetected":28,"harmless":0},"popular_threat_classification":{"suggested_threat_label":"trojan.coinminer/xmrig\u0007"}}}}`))
		case h2:
			w.Write([]byte(`{"data":{"attributes":{"last_analysis_stats":{"malicious":1,"undetected":69}}}}`))
		case h3:
			w.WriteHeader(404)
		case "limite":
			w.WriteHeader(429)
		case "torto":
			w.Write([]byte(`{"data":`))
		case "vazio":
			w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	vt := &VirusTotal{Chave: "chave", Base: srv.URL}
	ctx := context.Background()
	if r, err := vt.Consultar(ctx, h1); err != nil || !r.Encontrado || !r.Malicioso || r.Resumo != "apontado como malicioso por 41 de 70 motores (trojan.coinminer/xmrig)" {
		t.Errorf("malicioso: %+v %v", r, err)
	}
	if r, err := vt.Consultar(ctx, h2); err != nil || !r.Encontrado || r.Malicioso {
		t.Errorf("um motor só não torna malicioso: %+v %v", r, err)
	}
	if r, err := vt.Consultar(ctx, h3); err != nil || r.Encontrado {
		t.Errorf("desconhecido: %+v %v", r, err)
	}
	if _, err := vt.Consultar(ctx, "limite"); !errors.Is(err, ErrLimite) {
		t.Errorf("429: %v", err)
	}
	for _, ruim := range []string{"torto", "vazio"} {
		if _, err := vt.Consultar(ctx, ruim); err == nil {
			t.Errorf("%s deveria dar erro", ruim)
		}
	}
	if _, err := (&VirusTotal{Chave: "errada", Base: srv.URL}).Consultar(ctx, h1); err == nil || !strings.Contains(err.Error(), "chave recusada") {
		t.Errorf("chave errada: %v", err)
	}
	if caminhos[0] != "GET /files/"+h1 {
		t.Errorf("pedido: %v", caminhos[0])
	}
	// serviço lento: respeita o prazo do contexto
	lento := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(300 * time.Millisecond) }))
	defer lento.Close()
	curto, cancelar := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancelar()
	if _, err := (&VirusTotal{Chave: "chave", Base: lento.URL}).Consultar(curto, h1); err == nil {
		t.Error("serviço lento deveria estourar o prazo")
	}
}

func TestMalwareBazaar(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Auth-Key") != "chave" {
			w.WriteHeader(401)
			return
		}
		r.ParseForm()
		if r.PostForm.Get("query") != "get_info" || len(r.PostForm) != 2 {
			t.Errorf("formulário inesperado: %v", r.PostForm)
		}
		switch r.PostForm.Get("hash") {
		case h1:
			w.Write([]byte(`{"query_status":"ok","data":[{"signature":"CoinMiner","file_type":"elf","first_seen":"2026-11-02 10:00:00"}]}`))
		case h2:
			w.Write([]byte(`{"query_status":"hash_not_found"}`))
		case h3:
			w.Write([]byte(`{"query_status":"illegal_hash"}`))
		default:
			w.Write([]byte(`<html>`))
		}
	}))
	defer srv.Close()
	mb := &MalwareBazaar{Chave: "chave", Base: srv.URL}
	ctx := context.Background()
	if r, err := mb.Consultar(ctx, h1); err != nil || !r.Malicioso || !strings.Contains(r.Resumo, "CoinMiner") || !strings.Contains(r.Resumo, "2026-11-02") {
		t.Errorf("encontrado: %+v %v", r, err)
	}
	if r, err := mb.Consultar(ctx, h2); err != nil || r.Encontrado {
		t.Errorf("desconhecido: %+v %v", r, err)
	}
	for _, ruim := range []string{h3, "outro"} {
		if _, err := mb.Consultar(ctx, ruim); err == nil {
			t.Errorf("%s deveria dar erro", ruim)
		}
	}
}

type contador struct {
	n       int
	erroEm  int
	conhece map[string]bool
}

func (c *contador) Nome() string { return "contador" }
func (c *contador) Consultar(_ context.Context, h string) (Resposta, error) {
	c.n++
	if c.erroEm == c.n {
		return Resposta{}, ErrLimite
	}
	return Resposta{Encontrado: c.conhece[h], Malicioso: c.conhece[h], Resumo: "x"}, nil
}

func TestConsultarTodosLimiteCacheEErro(t *testing.T) {
	arq := filepath.Join(t.TempDir(), "sub", "cache.json")
	f := &contador{conhece: map[string]bool{h1: true}}
	res := ConsultarTodos(context.Background(), f, []string{h1, strings.ToUpper(h1), "lixo", h2, h3}, AbrirCache(arq), 2, 0)
	if res.Consultados != 2 || res.Pulados != 1 || len(res.Respostas) != 2 || len(res.Avisos) != 1 {
		t.Errorf("limite: %+v", res)
	}
	// o Windows não tem as permissões do Unix: lá só se confere que o arquivo existe
	if info, err := os.Stat(arq); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Errorf("cache: %v", err)
	}
	// segunda rodada: dois do cache, um novo
	res = ConsultarTodos(context.Background(), f, []string{h1, h2, h3}, AbrirCache(arq), 5, 0)
	if res.DoCache != 2 || res.Consultados != 1 || f.n != 3 {
		t.Errorf("cache: %+v (consultas %d)", res, f.n)
	}
	// limite do serviço interrompe, e o resto fica sem consulta
	g := &contador{erroEm: 2}
	res = ConsultarTodos(context.Background(), g, []string{h1, h2, h3}, AbrirCache(""), 10, 0)
	if res.Consultados != 1 || res.Pulados != 2 || g.n != 2 || !strings.Contains(strings.Join(res.Avisos, " "), "limite de consultas") {
		t.Errorf("erro: %+v (consultas %d)", res, g.n)
	}
	// cache corrompido vira cache vazio
	os.WriteFile(arq, []byte("{lixo"), 0o600)
	if _, ok := AbrirCache(arq).Buscar("contador", h1); ok {
		t.Error("cache corrompido não deveria responder")
	}
}

func TestListaENova(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("# comentário\n\n"+h1+"  /bin/ls\n"+strings.ToUpper(h2)+"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "ignorado.md"), []byte("texto"), 0o644)
	l, err := CarregarLista(dir)
	if err != nil || len(l) != 2 || !l[h1] || !l[h2] {
		t.Errorf("lista: %v %v", l, err)
	}
	os.WriteFile(filepath.Join(dir, "b.txt"), []byte(h1[:40]+"\n"), 0o644)
	if _, err := CarregarLista(dir); err == nil || !strings.Contains(err.Error(), "linha 1") {
		t.Errorf("lista com SHA-1 deveria dar erro: %v", err)
	}
	t.Setenv(VarVirusTotal, "")
	if _, err := Nova("virustotal"); err == nil || !strings.Contains(err.Error(), VarVirusTotal) {
		t.Errorf("sem chave: %v", err)
	}
	t.Setenv(VarMalwareBazaar, "k")
	if f, err := Nova("MalwareBazaar"); err != nil || f.Nome() != "malwarebazaar" {
		t.Errorf("Nova: %v", err)
	}
	if _, err := Nova("outro"); err == nil {
		t.Error("serviço desconhecido deveria dar erro")
	}
}
