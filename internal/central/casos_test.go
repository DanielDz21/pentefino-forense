package central

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func ler(t *testing.T, partes ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(partes...))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// somaDaPasta resume o conteúdo de uma pasta, para provar que nada mudou.
func somaDaPasta(t *testing.T, dir string) string {
	t.Helper()
	h := sha256.New()
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		fmt.Fprintf(h, "%s %d %x\n", p, info.Size(), sha256.Sum256(b))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func TestCasos(t *testing.T) {
	raiz := t.TempDir()
	if p := os.Getenv("PENTEFINO_CENTRAL_DE_TESTE"); p != "" { // deixa a central montada, para abrir o painel num navegador
		raiz = p
	}
	agora := time.Date(2027, 1, 12, 9, 0, 0, 0, time.UTC)
	cfg := Config{Pasta: raiz, Agora: func() time.Time { agora = agora.Add(time.Minute); return agora }}
	c := nova(t, cfg)
	ctx := context.Background()
	pacoteDoCaso(t, c.Entrada(), "limpa01", "INC-2027-001", limpa)
	pacoteDoCaso(t, c.Entrada(), "srv01", "INC-2027-001", atacada)
	pacoteDoCaso(t, c.Entrada(), "pc07", "Suspeita <b>RH</b>/2027", limpa)
	if n := c.Varrer(ctx); n != 3 {
		t.Fatalf("tratou %d pacotes", n)
	}
	casos := c.Casos()
	if len(casos) != 2 {
		t.Fatalf("casos: %+v", casos)
	}
	var inc, rh Caso
	for _, k := range casos {
		if k.Nome == "INC-2027-001" {
			inc = k
		} else {
			rh = k
		}
	}
	if inc.Slug != "INC-2027-001" || inc.Estado != EstadoNovo || len(inc.Maquinas) != 2 || inc.Maquinas[0].Host != "srv01" ||
		inc.Nivel != "crítica" || inc.Risco < 70 || !inc.Consolidado || inc.Pacotes != 2 {
		t.Errorf("caso do incidente: %+v", inc)
	}
	if !strings.HasPrefix(rh.Slug, "Suspeita__b_RH__b__2027-") || len(rh.Maquinas) != 1 || rh.Consolidado {
		t.Errorf("caso de uma máquina: %+v", rh)
	}
	indice := ler(t, c.Saida(), "index.html")
	for _, trecho := range []string{`<a href="casos/INC-2027-001/index.html">INC-2027-001</a>`, "Casos (2)", "Suspeita &lt;b&gt;RH&lt;/b&gt;/2027", `href="casos/` + rh.Slug + `/index.html"`} {
		if !strings.Contains(indice, trecho) {
			t.Errorf("índice sem %q", trecho)
		}
	}
	pag := ler(t, c.Saida(), "casos", "INC-2027-001", "index.html")
	for _, trecho := range []string{"<h1>Caso INC-2027-001</h1>", "srv01", "limpa01", `href="consolidado/consolidado.html"`, `href="../../` + inc.Maquinas[0].Relatorio + `"`, "Nenhum registro ainda."} {
		if !strings.Contains(pag, trecho) {
			t.Errorf("página do caso sem %q", trecho)
		}
	}
	if cons := ler(t, c.Saida(), "casos", "INC-2027-001", "consolidado", "consolidado.html"); !strings.Contains(cons, "srv01") || !strings.Contains(cons, "limpa01") || strings.Contains(cons, "pc07") {
		t.Error("o consolidado do caso deveria ter as duas máquinas dele e só elas")
	}

	// decisões da equipe: só acrescentam, e não tocam nos pacotes nem nos relatórios
	antesPacotes, antesRelatorio := somaDaPasta(t, filepath.Join(raiz, "pacotes")), ler(t, c.Saida(), inc.Maquinas[0].Relatorio)
	passos := [][3]string{
		{"ana", TipoEstado, EstadoEmAnalise},
		{"ana", TipoResponsavel, "  Bruno Lima "},
		{"bruno", TipoAnotacao, "Servidor isolado às 10h.\r\n<script>alert(1)</script>"},
		{"", TipoAnotacao, "segunda nota"},
	}
	for _, p := range passos {
		if err := c.AnotarCaso("INC-2027-001", p[0], p[1], p[2]); err != nil {
			t.Fatalf("%v: %v", p, err)
		}
	}
	recusados := [][2]string{
		{TipoEstado, "arquivado"}, {TipoAnotacao, "   "}, {TipoAnotacao, strings.Repeat("a", maxAnotacao+1)},
		{TipoAnotacao, "com \x00 nulo"}, {TipoResponsavel, "duas\nlinhas"}, {"apagar", "x"}, {TipoAnotacao, string([]byte{0xff, 0xfe})},
	}
	for _, r := range recusados {
		var entrada ErroDeEntrada
		if err := c.AnotarCaso("INC-2027-001", "ana", r[0], r[1]); !errors.As(err, &entrada) {
			t.Errorf("%q deveria ser recusado como erro de entrada: %v", r, err)
		}
	}
	if err := c.AnotarCaso("NAO-EXISTE", "ana", TipoAnotacao, "x"); err == nil {
		t.Error("caso desconhecido aceito")
	}
	if n := strings.Count(ler(t, raiz, "casos.jsonl"), "\n"); n != len(passos) {
		t.Errorf("casos.jsonl com %d linhas", n)
	}
	if somaDaPasta(t, filepath.Join(raiz, "pacotes")) != antesPacotes || ler(t, c.Saida(), inc.Maquinas[0].Relatorio) != antesRelatorio {
		t.Error("anotar mexeu em pacote ou em relatório")
	}
	confere := func(c *Central) {
		t.Helper()
		var k Caso
		for _, x := range c.Casos() {
			if x.Nome == "INC-2027-001" {
				k = x
			}
		}
		if k.Estado != EstadoEmAnalise || k.Responsavel != "Bruno Lima" || len(k.Historico) != 4 || k.Historico[3].Autor != "equipe" ||
			k.Historico[2].Valor != "Servidor isolado às 10h.\n<script>alert(1)</script>" || !k.Historico[1].Quando.After(k.Historico[0].Quando) {
			t.Errorf("caso depois das decisões: %+v", k)
		}
	}
	confere(c)
	pag = ler(t, c.Saida(), "casos", "INC-2027-001", "index.html")
	for _, trecho := range []string{"<dd>em análise</dd>", "<dd>Bruno Lima</dd>", "&lt;script&gt;alert(1)&lt;/script&gt;", "bruno anotou:", "ana mudou o estado para", "Histórico (4)", `<option selected>em análise</option>`} {
		if !strings.Contains(pag, trecho) {
			t.Errorf("página do caso sem %q", trecho)
		}
	}
	if strings.Contains(pag, "<script>alert(1)</script>") {
		t.Error("anotação saiu como marcação HTML")
	}
	if !strings.Contains(ler(t, c.Saida(), "index.html"), "<td>em análise</td><td>Bruno Lima</td>") {
		t.Error("índice sem o estado e o responsável do caso")
	}
	// a central sobe de novo e o histórico continua lá, mesmo com uma linha truncada no fim
	f, _ := os.OpenFile(filepath.Join(raiz, "casos.jsonl"), os.O_APPEND|os.O_WRONLY, 0o640)
	f.WriteString(`{"quando_utc":"2027-01-12T10:00:00Z","caso":"INC-20`)
	f.Close()
	confere(nova(t, cfg))
}

func TestSlugDoCaso(t *testing.T) {
	for caso, quer := range map[string]string{"INC-2027-001": "INC-2027-001", "a_b.c": "a_b.c"} {
		if s := slugDoCaso(caso); s != quer {
			t.Errorf("%q: %q", caso, s)
		}
	}
	vistos := map[string]string{}
	for _, caso := range []string{"../../etc", "..", ".", "caso com espaço", "caso/com/barra", "caso_com_barra", "ação", strings.Repeat("x", 300), strings.Repeat("x", 301), "<script>"} {
		s := slugDoCaso(caso)
		if !reCaminhoCaso.MatchString("/painel/casos/"+s+"/") || strings.HasPrefix(s, ".") || strings.Contains(s, "/") {
			t.Errorf("%q virou nome de pasta inválido: %q", caso, s)
		}
		if outro, ok := vistos[s]; ok {
			t.Errorf("%q e %q caíram na mesma pasta %q", caso, outro, s)
		}
		vistos[s] = caso
	}
}

func TestPainelDosCasos(t *testing.T) {
	c := nova(t, Config{})
	pacoteDoCaso(t, c.Entrada(), "srv01", "INC-2027-001", atacada)
	if n := c.Varrer(context.Background()); n != 1 {
		t.Fatalf("tratou %d pacotes", n)
	}
	equipe, leitura := strings.Repeat("e", 32), strings.Repeat("l", 32)
	s := &Servidor{C: c, Tokens: map[string]string{equipe: "Ana Souza", leitura: PrefixoLeitura + "Auditoria"}, MaxPacote: 1 << 20, Painel: true}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	cli := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	pedir := func(metodo, caminho, token string, form url.Values, cab map[string]string) (*http.Response, string) {
		t.Helper()
		var corpo io.Reader
		if form != nil {
			corpo = strings.NewReader(form.Encode())
		}
		req, _ := http.NewRequest(metodo, srv.URL+caminho, corpo)
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if token != "" {
			req.SetBasicAuth("equipe", token)
		}
		for k, v := range cab {
			req.Header.Set(k, v)
		}
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	const pagina = "/painel/casos/INC-2027-001/"
	nota := url.Values{"acao": {TipoAnotacao}, "valor": {"Isolado da rede."}}

	// leitura: os dois tokens abrem; formulário só é permitido na página do caso
	for _, tk := range []string{equipe, leitura} {
		resp, corpo := pedir("GET", pagina, tk, nil, nil)
		if resp.StatusCode != 200 || !strings.Contains(corpo, "<h1>Caso INC-2027-001</h1>") || !strings.HasSuffix(resp.Header.Get("Content-Security-Policy"), "form-action 'self'") {
			t.Errorf("página do caso: %d, CSP %q", resp.StatusCode, resp.Header.Get("Content-Security-Policy"))
		}
	}
	if resp, _ := pedir("GET", "/painel/", equipe, nil, nil); !strings.HasSuffix(resp.Header.Get("Content-Security-Policy"), "form-action 'none'") {
		t.Errorf("CSP do índice: %q", resp.Header.Get("Content-Security-Policy"))
	}
	recusas := []struct {
		nome, metodo, caminho, token string
		form                         url.Values
		cab                          map[string]string
		quer                         int
	}{
		{"sem senha", "POST", pagina, "", nota, nil, 401},
		{"token errado", "POST", pagina, strings.Repeat("x", 32), nota, nil, 401},
		{"token de leitura", "POST", pagina, leitura, nota, nil, 403},
		{"vindo de outro site", "POST", pagina, equipe, nota, map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		{"origem diferente", "POST", pagina, equipe, nota, map[string]string{"Origin": "https://outro.exemplo"}, 403},
		{"caso que não existe", "POST", "/painel/casos/OUTRO/", equipe, nota, nil, 404},
		{"fora da página de caso", "POST", "/painel/index.html", equipe, nota, nil, 405},
		{"relatório de máquina", "POST", "/painel/casos/INC-2027-001/consolidado/consolidado.html", equipe, nota, nil, 405},
		{"estado inválido", "POST", pagina, equipe, url.Values{"acao": {TipoEstado}, "valor": {"apagado"}}, nil, 400},
		{"grande demais", "POST", pagina, equipe, url.Values{"acao": {TipoAnotacao}, "valor": {strings.Repeat("a", 70<<10)}}, nil, 400},
		{"apagar", "DELETE", pagina, equipe, nil, nil, 405},
	}
	for _, r := range recusas {
		if resp, corpo := pedir(r.metodo, r.caminho, r.token, r.form, r.cab); resp.StatusCode != r.quer {
			t.Errorf("%s: veio %d, queria %d (%s)", r.nome, resp.StatusCode, r.quer, strings.TrimSpace(corpo))
		}
	}
	if k := c.Casos()[0]; len(k.Historico) != 0 {
		t.Fatalf("pedido recusado deixou registro: %+v", k.Historico)
	}
	// o token de leitura também não envia pacote
	req, _ := http.NewRequest("PUT", srv.URL+"/receber/x.zip?token="+leitura, strings.NewReader("PK"))
	if resp, err := cli.Do(req); err != nil || resp.StatusCode != 403 {
		t.Errorf("envio com token de leitura: %v %v", resp, err)
	}

	// aceitos: navegador na mesma origem e cliente de linha de comando
	aceitos := []struct {
		form url.Values
		cab  map[string]string
	}{
		{nota, map[string]string{"Sec-Fetch-Site": "same-origin"}},
		{url.Values{"acao": {TipoEstado}, "valor": {EstadoEncerrado}}, map[string]string{"Origin": srv.URL}},
		{url.Values{"acao": {TipoResponsavel}, "valor": {"Bruno Lima"}}, nil},
	}
	for _, a := range aceitos {
		resp, corpo := pedir("POST", pagina, equipe, a.form, a.cab)
		if resp.StatusCode != 303 || resp.Header.Get("Location") != pagina {
			t.Errorf("%v: %d %s", a.form, resp.StatusCode, corpo)
		}
	}
	k := c.Casos()[0]
	if k.Estado != EstadoEncerrado || k.Responsavel != "Bruno Lima" || len(k.Historico) != 3 || k.Historico[0].Autor != "Ana Souza" || k.Historico[0].Valor != "Isolado da rede." {
		t.Errorf("caso depois do painel: %+v", k)
	}
	if _, corpo := pedir("GET", pagina, leitura, nil, nil); !strings.Contains(corpo, "Ana Souza anotou:") || !strings.Contains(corpo, "<dd>encerrado</dd>") {
		t.Error("a página do caso não mostra o que foi registrado pelo painel")
	}
}
