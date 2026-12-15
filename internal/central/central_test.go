package central

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/analysis"
	"github.com/DanielDz21/pentefino-forense/internal/assinatura"
	"github.com/DanielDz21/pentefino-forense/internal/cifra"
	"github.com/DanielDz21/pentefino-forense/internal/envio"
	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

const procHdr = "pid,ppid,nome,uid,inicio_utc,exe,exe_apagado,sha256_exe,cmdline,cwd\n"

var (
	limpa   = map[string]string{"arquivos/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"}
	atacada = map[string]string{
		"arquivos/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
		"processos/processos_proc.csv": procHdr +
			"200,1,minerd,0,2027-01-02T11:00:00Z,/tmp/.y/minerd,true," + strings.Repeat("b2", 32) + ",/tmp/.y/minerd -o pool,/\n",
	}
)

// pacote monta uma coleta selada (.zip e .sha256) em dir e devolve o .zip.
func pacote(t *testing.T, dir, host string, arquivos map[string]string) string {
	t.Helper()
	return pacoteDoCaso(t, dir, host, "CASO-"+host, arquivos)
}

// pacoteDoCaso é o pacote com o identificador de caso escolhido.
func pacoteDoCaso(t *testing.T, dir, host, caso string, arquivos map[string]string) string {
	t.Helper()
	pasta := filepath.Join(dir, host+"_CASO_20270102T100000Z")
	m := &evidence.Manifest{OS: "linux", Hostname: host, CaseID: caso, Privileged: true, Started: time.Now().UTC(), Finished: time.Now().UTC()}
	for rel, conteudo := range arquivos {
		p := filepath.Join(pasta, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(conteudo), 0o644)
		sum, n, _ := evidence.HashFile(p)
		m.Add(evidence.Entry{ArtifactID: rel, File: rel, SHA256: sum, Size: n, Status: evidence.StatusOK})
	}
	if err := m.Write(pasta); err != nil {
		t.Fatal(err)
	}
	z, soma, err := evidence.Zip(pasta)
	if err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(pasta)
	os.WriteFile(z+".sha256", []byte(soma+"  "+filepath.Base(z)+"\n"), 0o644)
	return z
}

type coletor struct {
	mu     sync.Mutex
	corpos []map[string]any
}

func (c *coletor) servidor(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var j map[string]any
		if err := json.NewDecoder(r.Body).Decode(&j); err != nil || r.Method != http.MethodPost {
			t.Errorf("aviso malformado: %v", err)
		}
		c.mu.Lock()
		c.corpos = append(c.corpos, j)
		c.mu.Unlock()
	}))
}

func (c *coletor) textos() (out []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, j := range c.corpos {
		out = append(out, j["text"].(string))
	}
	return out
}

func nova(t *testing.T, cfg Config) *Central {
	t.Helper()
	if cfg.Pasta == "" {
		cfg.Pasta = t.TempDir()
	}
	cfg.Versao = "teste"
	cfg.Analise.SemSigma = true
	c, err := Nova(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func ultimo(c *Central) Registro {
	rs := c.Registros()
	return rs[len(rs)-1]
}

func TestEsteiraCompleta(t *testing.T) {
	avisos := &coletor{}
	hook := avisos.servidor(t)
	defer hook.Close()
	raiz := t.TempDir()
	c := nova(t, Config{Pasta: raiz, Aviso: &Aviso{URL: hook.URL, APartirDe: analysis.Alta, Campos: true, LinkBase: "https://central.exemplo/"}})
	ctx := context.Background()

	// máquina limpa e máquina atacada chegam juntas
	pacote(t, c.Entrada(), "limpa01", limpa)
	z := pacote(t, c.Entrada(), "srv01", atacada)
	if n := c.Varrer(ctx); n != 2 {
		t.Fatalf("tratou %d pacotes", n)
	}
	rs := c.Registros()
	if len(rs) != 2 || rs[0].Resultado != ResAnalisado || rs[1].Resultado != ResAnalisado {
		t.Fatalf("registros: %+v", rs)
	}
	if rs[1].Host != "srv01" || rs[1].Nivel != "crítica" || rs[1].Risco < 70 || rs[0].Nivel == "crítica" {
		t.Errorf("níveis: %+v", rs)
	}
	for _, p := range []string{
		"saida/srv01_CASO_20270102T100000Z_analise/relatorio.html", "saida/limpa01_CASO_20270102T100000Z_analise/achados.json",
		"saida/index.html", "saida/consolidado/consolidado.html", "pacotes/srv01_CASO_20270102T100000Z.zip", "pacotes/srv01_CASO_20270102T100000Z.zip.sha256",
	} {
		if _, err := os.Stat(filepath.Join(raiz, p)); err != nil {
			t.Errorf("faltou %s", p)
		}
	}
	if itens, _ := os.ReadDir(c.Entrada()); len(itens) != 0 {
		t.Errorf("a entrada deveria ficar vazia: %v", itens)
	}
	indice, _ := os.ReadFile(filepath.Join(raiz, "saida/index.html"))
	if !bytes.Contains(indice, []byte("srv01_CASO_20270102T100000Z_analise/relatorio.html")) || !bytes.Contains(indice, []byte("consolidado/consolidado.html")) {
		t.Error("índice sem o link do relatório ou do consolidado")
	}
	// um aviso só, o da máquina atacada, sem evidência
	ts := avisos.textos()
	if len(ts) != 1 || !strings.Contains(ts[0], "srv01") || !strings.Contains(ts[0], "CRÍTICA") ||
		!strings.Contains(ts[0], "https://central.exemplo/painel/srv01_CASO_20270102T100000Z_analise/relatorio.html") || strings.Contains(ts[0], "PID 200") {
		t.Errorf("avisos: %q", ts)
	}
	if d, _ := avisos.corpos[0]["pentefino"].(map[string]any); d == nil || d["host"] != "srv01" || d["tipo"] != "analise" {
		t.Errorf("campos do aviso: %v", avisos.corpos[0])
	}

	// o mesmo pacote de novo: descartado, sem novo aviso nem nova análise
	os.RemoveAll(filepath.Join(raiz, "x"))
	pacote(t, c.Entrada(), "srv01", atacada)
	orig, _ := os.ReadFile(filepath.Join(raiz, "pacotes", filepath.Base(z)))
	os.WriteFile(filepath.Join(c.Entrada(), filepath.Base(z)), orig, 0o644)
	sum, _, _ := evidence.HashFile(filepath.Join(c.Entrada(), filepath.Base(z)))
	os.WriteFile(filepath.Join(c.Entrada(), filepath.Base(z)+".sha256"), []byte(sum+"\n"), 0o644)
	c.Varrer(ctx)
	if r := ultimo(c); r.Resultado != ResRepetido || len(avisos.textos()) != 1 {
		t.Errorf("repetido: %+v, avisos %d", r, len(avisos.textos()))
	}

	// reinício: o estado volta do arquivo e o repetido continua barrado
	c2 := nova(t, Config{Pasta: raiz})
	if len(c2.Registros()) != 3 || !c2.vistos[sum] {
		t.Errorf("estado relido: %d registros", len(c2.Registros()))
	}
	// linha truncada no estado não impede a partida
	f, _ := os.OpenFile(filepath.Join(raiz, "estado.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"sha256":"abc","resul`)
	f.Close()
	if c3 := nova(t, Config{Pasta: raiz}); len(c3.Registros()) != 3 {
		t.Errorf("estado com linha truncada: %d", len(c3.Registros()))
	}
}

func TestQuarentena(t *testing.T) {
	avisos := &coletor{}
	hook := avisos.servidor(t)
	defer hook.Close()
	_, pubAss, _ := assinatura.GerarChaves(t.TempDir())
	pub, err := assinatura.LerPublica(pubAss)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	casos := map[string]struct {
		cfg    Config
		mexer  func(z string)
		motivo string
	}{
		"byte trocado": {mexer: func(z string) {
			b, _ := os.ReadFile(z)
			b[len(b)/2] ^= 0xff
			os.WriteFile(z, b, 0o644)
		}, motivo: "não confere com o .sha256"},
		"conteúdo trocado e hash refeito": {mexer: func(z string) {
			// quem adultera e refaz o .sha256 é pego pelo manifesto
			dir := filepath.Dir(z)
			os.Remove(z)
			os.Remove(z + ".sha256")
			novo := pacote(t, dir, "srv01", atacada)
			b, _ := os.ReadFile(novo)
			i := bytes.Index(b, []byte("minerd"))
			_ = i
			// troca um arquivo dentro do zip: refaz o zip sem atualizar o manifesto
			refazerComArquivoTrocado(t, novo)
		}, motivo: "não conferem com o manifesto"},
		"hash ilegível": {mexer: func(z string) { os.WriteFile(z+".sha256", []byte("lixo\n"), 0o644) }, motivo: "arquivo de hash ilegível"},
		"não é zip": {mexer: func(z string) {
			os.WriteFile(z, []byte("isto não é um zip"), 0o644)
			s, _, _ := evidence.HashFile(z)
			os.WriteFile(z+".sha256", []byte(s+"\n"), 0o644)
		}, motivo: "pacote inválido"},
		"sem assinatura": {cfg: Config{ChavePublica: pub}, mexer: func(string) {}, motivo: "sem assinatura"},
		"assinado por outra chave": {cfg: Config{ChavePublica: pub}, mexer: func(z string) {
			privOutra, _, _ := assinatura.GerarChaves(t.TempDir())
			priv, _ := assinatura.LerPrivada(privOutra)
			if _, err := assinatura.Assinar(z, priv, "intruso", ""); err != nil {
				t.Fatal(err)
			}
		}, motivo: "não é a da equipe"},
		"cifrado sem chave na central": {mexer: func(z string) {
			_, pubC, _ := cifra.GerarChaves(t.TempDir())
			rs, _, _ := cifra.Destinatarios(pubC)
			s, err := cifra.Cifrar(z, z+".age", rs)
			if err != nil {
				t.Fatal(err)
			}
			os.WriteFile(z+".age.sha256", []byte(s+"\n"), 0o644)
			os.Remove(z)
		}, motivo: "não tem a chave privada"},
	}
	for nome, caso := range casos {
		t.Run(nome, func(t *testing.T) {
			caso.cfg.Aviso = &Aviso{URL: hook.URL, APartirDe: analysis.Critica}
			c := nova(t, caso.cfg)
			antes := len(avisos.textos())
			z := pacote(t, c.Entrada(), "srv01", limpa)
			caso.mexer(z)
			c.Varrer(ctx)
			r := ultimo(c)
			if r.Resultado != ResQuarentena || !strings.Contains(r.Motivo, caso.motivo) {
				t.Fatalf("registro: %+v", r)
			}
			q, _ := filepath.Glob(filepath.Join(c.dir("quarentena"), "*", "MOTIVO.txt"))
			if len(q) != 1 {
				t.Errorf("quarentena: %v", q)
			}
			if itens, _ := os.ReadDir(c.Entrada()); len(itens) != 0 {
				t.Errorf("sobrou na entrada: %v", itens)
			}
			if _, err := os.Stat(filepath.Join(c.Saida(), "srv01_CASO_20270102T100000Z_analise")); err == nil {
				t.Error("pacote em quarentena foi analisado")
			}
			if ts := avisos.textos(); len(ts) != antes+1 || !strings.Contains(ts[len(ts)-1], "QUARENTENA") {
				t.Errorf("faltou o aviso de quarentena")
			}
		})
	}
}

// refazerComArquivoTrocado regrava o zip com um arquivo alterado e o
// manifesto original, e refaz o .sha256, como faria quem adultera o pacote.
func refazerComArquivoTrocado(t *testing.T, z string) {
	t.Helper()
	dir := strings.TrimSuffix(z, ".zip")
	m := &evidence.Manifest{OS: "linux", Hostname: "srv01", CaseID: "CASO-srv01", Privileged: true, Started: time.Now().UTC(), Finished: time.Now().UTC()}
	p := filepath.Join(dir, "arquivos/etc/passwd")
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte("root:x:0:0:root:/root:/bin/bash\n"), 0o644)
	sum, n, _ := evidence.HashFile(p)
	m.Add(evidence.Entry{ArtifactID: "passwd", File: "arquivos/etc/passwd", SHA256: sum, Size: n, Status: evidence.StatusOK})
	if err := m.Write(dir); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(p, []byte("root:x:0:0:root:/root:/bin/bash\nintruso:x:0:0::/:/bin/sh\n"), 0o644) // depois do selo
	os.Remove(z)
	z2, soma, err := evidence.Zip(dir)
	if err != nil || z2 != z {
		t.Fatal(err)
	}
	os.RemoveAll(dir)
	os.WriteFile(z+".sha256", []byte(soma+"\n"), 0o644)
}

func TestCifradoAssinadoBaseEAmostras(t *testing.T) {
	privC, pubC, _ := cifra.GerarChaves(t.TempDir())
	ids, _ := cifra.Identidades(privC)
	rs, _, _ := cifra.Destinatarios(pubC)
	privA, pubA, _ := assinatura.GerarChaves(t.TempDir())
	priv, _ := assinatura.LerPrivada(privA)
	pub, _ := assinatura.LerPublica(pubA)
	c := nova(t, Config{Identidades: ids, ChavePublica: pub})
	ctx := context.Background()

	// linha de base da máquina, posta pela equipe
	base := pacote(t, t.TempDir(), "srv01", limpa)
	b, _ := os.ReadFile(base)
	os.WriteFile(filepath.Join(c.dir("bases"), "SRV01.zip"), b, 0o644)

	// pacote assinado e cifrado, como o coletor entrega com -cifrar
	z := pacote(t, c.Entrada(), "srv01", atacada)
	if _, err := assinatura.Assinar(z, priv, "Ana", ""); err != nil {
		t.Fatal(err)
	}
	soma, err := cifra.Cifrar(z, z+".age", rs)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(z+".age.sha256", []byte(soma+"\n"), 0o644)
	os.Remove(z)
	// e o pacote de amostras, que não pode ser aberto
	am := filepath.Join(c.Entrada(), "srv01_CASO_20270102T100000Z_amostras.zip.age")
	somaAm, _ := cifra.Cifrar(base, am, rs)
	os.WriteFile(am+".sha256", []byte(somaAm+"\n"), 0o644)

	if n := c.Varrer(ctx); n != 2 {
		t.Fatalf("tratou %d", n)
	}
	var analisado, amostras *Registro
	for i, r := range c.Registros() {
		switch r.Resultado {
		case ResAnalisado:
			analisado = &c.Registros()[i]
		case ResAmostras:
			amostras = &c.Registros()[i]
		}
	}
	if analisado == nil || !strings.Contains(analisado.Assinado, "chave da equipe") || analisado.Base != "SRV01.zip" || analisado.Nivel != "crítica" {
		t.Errorf("analisado: %+v (todos: %+v)", analisado, c.Registros())
	}
	if amostras == nil {
		t.Fatalf("amostras: %+v", c.Registros())
	}
	if _, err := os.Stat(filepath.Join(c.dir("pacotes"), filepath.Base(am))); err != nil {
		t.Error("pacote de amostras não foi guardado")
	}
	if _, err := os.Stat(strings.TrimSuffix(filepath.Join(c.dir("pacotes"), filepath.Base(am)), ".age")); err == nil {
		t.Error("pacote de amostras foi decifrado")
	}
}

func TestEsperaEPacoteSemHash(t *testing.T) {
	agora := time.Now()
	c := nova(t, Config{Espera: time.Minute, Agora: func() time.Time { return agora }})
	z := pacote(t, c.Entrada(), "srv01", limpa)
	if n := c.Varrer(context.Background()); n != 0 {
		t.Fatal("tratou pacote que ainda podia estar chegando")
	}
	agora = agora.Add(2 * time.Minute)
	if n := c.Varrer(context.Background()); n != 1 {
		t.Fatal("não tratou depois da espera")
	}
	// pacote sem .sha256: espera, e depois de 30 minutos vai para a quarentena
	z = pacote(t, c.Entrada(), "srv02", limpa)
	os.Remove(z + ".sha256")
	c.Varrer(context.Background())
	if len(c.Registros()) != 1 {
		t.Fatal("pacote sem hash não deveria ser tratado de imediato")
	}
	agora = agora.Add(40 * time.Minute)
	c.Varrer(context.Background())
	if r := ultimo(c); r.Resultado != ResQuarentena || !strings.Contains(r.Motivo, "não chegou") {
		t.Errorf("registro: %+v", r)
	}
}

func put(t *testing.T, url, nome string, corpo []byte, md5ok bool) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPut, url+"/receber/"+nome, bytes.NewReader(corpo))
	if md5ok {
		s := md5.Sum(corpo)
		req.Header.Set("Content-MD5", base64.StdEncoding.EncodeToString(s[:]))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

func TestRecebimentoHTTP(t *testing.T) {
	c := nova(t, Config{})
	token := strings.Repeat("t", 32)
	s := &Servidor{C: c, Tokens: map[string]string{token: "filial sul"}, MaxPacote: 1 << 20, Painel: true}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	comToken := func(nome string) string { return nome + "?token=" + token }

	recusas := map[string]int{
		"a.zip":                                  404, // sem token
		"a.zip?token=" + strings.Repeat("x", 32): 404, // token errado
		comToken("a.exe"):                        400,
		comToken(".oculto.zip"):                  400,
		comToken("..%2F..%2Fetc%2Fa.zip"):        400,
		comToken("sub/a.zip"):                    400,
		comToken("a.zip.sha256.txt"):             400,
	}
	for caminho, quer := range recusas {
		if resp := put(t, srv.URL, caminho, []byte("x"), true); resp.StatusCode != quer {
			t.Errorf("%s: HTTP %d, esperado %d", caminho, resp.StatusCode, quer)
		}
	}
	if resp := put(t, srv.URL, comToken("grande.zip"), make([]byte, 2<<20), true); resp.StatusCode != 413 {
		t.Errorf("acima do limite: HTTP %d", resp.StatusCode)
	}
	if resp := put(t, srv.URL, comToken("hash.sha256"), make([]byte, 2<<20), true); resp.StatusCode != 413 {
		t.Errorf("acompanhante grande: HTTP %d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/receber/"+comToken("m.zip"), strings.NewReader("abc"))
	req.Header.Set("Content-MD5", "AAAAAAAAAAAAAAAAAAAAAA==")
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 400 {
		t.Errorf("MD5 errado: HTTP %d", resp.StatusCode)
	}
	if resp, _ := http.Get(srv.URL + "/receber/" + comToken("a.zip")); resp.StatusCode != 405 {
		t.Errorf("GET no recebimento: HTTP %d", resp.StatusCode)
	}
	if itens, _ := os.ReadDir(c.Entrada()); len(itens) != 0 {
		t.Fatalf("recusas deixaram arquivo na entrada: %v", itens)
	}

	// envio de verdade, com o mesmo código do "coletar -enviar"
	z := pacote(t, t.TempDir(), "srv01", atacada)
	destino := srv.URL + "/receber/" + envio.Marcador + "?token=" + token
	recibos, err := envio.Enviar(context.Background(), destino, envio.ArquivosDoPacote(z), envio.Opcoes{PermitirHTTP: true, Tentativas: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recibos {
		if !strings.Contains(r.Conferencia, "mesmo MD5") || strings.Contains(r.Destino, token) {
			t.Errorf("recibo: %+v", r)
		}
	}
	// reenvio do mesmo arquivo é aceito; nome igual com conteúdo diferente, não
	b, _ := os.ReadFile(z)
	if resp := put(t, srv.URL, comToken(filepath.Base(z)), b, true); resp.StatusCode != 201 {
		t.Errorf("reenvio idêntico: HTTP %d", resp.StatusCode)
	}
	if resp := put(t, srv.URL, comToken(filepath.Base(z)), []byte("outro"), true); resp.StatusCode != 409 {
		t.Errorf("conteúdo diferente: HTTP %d", resp.StatusCode)
	}
	if n := c.Varrer(context.Background()); n != 1 || ultimo(c).Resultado != ResAnalisado {
		t.Fatalf("pacote recebido por HTTP não foi analisado: %+v", c.Registros())
	}

	// painel: só com o token como senha, só leitura, sem sair da pasta
	painel := func(caminho, senha, metodo string) *http.Response {
		req, _ := http.NewRequest(metodo, srv.URL+caminho, nil)
		if senha != "" {
			req.SetBasicAuth("equipe", senha)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if resp := painel("/painel/", "", "GET"); resp.StatusCode != 401 {
		t.Errorf("painel sem senha: %d", resp.StatusCode)
	}
	if resp := painel("/painel/", "errada-errada-errada-errada", "GET"); resp.StatusCode != 401 {
		t.Errorf("painel com senha errada: %d", resp.StatusCode)
	}
	resp := painel("/painel/", token, "GET")
	corpo, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !bytes.Contains(corpo, []byte("Central de triagem")) || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("painel: %d", resp.StatusCode)
	}
	if resp := painel("/painel/srv01_CASO_20270102T100000Z_analise/relatorio.html", token, "GET"); resp.StatusCode != 200 {
		t.Errorf("relatório pelo painel: %d", resp.StatusCode)
	}
	for _, fora := range []string{"/painel/../estado.jsonl", "/painel/..%2Festado.jsonl", "/painel/%2e%2e/pacotes/"} {
		if resp := painel(fora, token, "GET"); resp.StatusCode == 200 {
			b, _ := io.ReadAll(resp.Body)
			if bytes.Contains(b, []byte("sha256")) && !bytes.Contains(b, []byte("<html")) {
				t.Errorf("%s saiu da pasta do painel", fora)
			}
		}
	}
	if resp := painel("/painel/index.html", token, "DELETE"); resp.StatusCode != 405 {
		t.Errorf("painel aceita escrita: %d", resp.StatusCode)
	}
}

func TestTextoDoAvisoELimpo(t *testing.T) {
	if got := limpo("srv01\n@todos clique em http://x\x00"+strings.Repeat("a", 300), 40); strings.ContainsAny(got, "\n\x00") || len([]rune(got)) > 41 {
		t.Errorf("limpo: %q", got)
	}
}

func TestTokensEURLDoAviso(t *testing.T) {
	arq := filepath.Join(t.TempDir(), "tokens.txt")
	t1, _ := NovoToken()
	os.WriteFile(arq, []byte("# tokens\n"+t1+" filial sul\n"), 0o600)
	if tks, err := LerTokens(arq); err != nil || tks[t1] != "filial sul" || len(t1) < TamanhoMinToken {
		t.Errorf("tokens: %v %v", tks, err)
	}
	os.WriteFile(arq, []byte("curto\n"), 0o600)
	if _, err := LerTokens(arq); err == nil {
		t.Error("token curto deveria ser recusado")
	}
	for url, ok := range map[string]bool{
		"https://hooks.exemplo/x": true, "http://127.0.0.1:9000/x": true, "http://localhost/x": true,
		"http://hooks.exemplo/x": false, "ftp://x/y": false, "": false,
	} {
		if err := ValidarURLDoAviso(url); (err == nil) != ok {
			t.Errorf("%q: %v", url, err)
		}
	}
}

func TestAvisoNaoVazaAURLNemTravaAFila(t *testing.T) {
	var logs []string
	c := nova(t, Config{Log: func(f string, a ...any) {
		logs = append(logs, strings.TrimSpace(strings.Join([]string{f, strings.Join(func() (s []string) {
			for _, x := range a {
				if e, ok := x.(error); ok {
					s = append(s, e.Error())
				} else if str, ok := x.(string); ok {
					s = append(s, str)
				}
			}
			return
		}(), " ")}, " ")))
	},
		Aviso: &Aviso{URL: "http://127.0.0.1:1/segredo-do-webhook", APartirDe: analysis.Info, Cliente: &http.Client{Timeout: 200 * time.Millisecond}}})
	pacote(t, c.Entrada(), "srv01", atacada)
	if n := c.Varrer(context.Background()); n != 1 || ultimo(c).Resultado != ResAnalisado {
		t.Fatalf("webhook fora do ar não pode impedir a análise: %+v", c.Registros())
	}
	todos := strings.Join(logs, "\n")
	if !strings.Contains(todos, "aviso não entregue") || strings.Contains(todos, "segredo-do-webhook") {
		t.Errorf("logs: %s", todos)
	}
}
