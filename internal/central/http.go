package central

import (
	"bufio"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Servidor recebe os pacotes por HTTP, com o mesmo PUT que o "coletar
// -enviar <url>" já faz, e opcionalmente serve o painel (só leitura).
//
//	PUT /receber/<arquivo>?token=<token>   pacote e acompanhantes
//	GET /painel/...                         relatórios (autenticação básica: a senha é o token)
//	GET /saude                              "ok", sem autenticação
type Servidor struct {
	C         *Central
	Tokens    map[string]string // token -> rótulo (quem envia)
	MaxPacote int64             // bytes; 0 usa 8 GiB
	Painel    bool
}

const (
	maxPacotePadrao = 8 << 30
	maxAcompanhante = 1 << 20
	TamanhoMinToken = 24
)

var reNomeRecebido = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$`)

// NovoToken gera um token aleatório.
func NovoToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// LerTokens lê o arquivo de tokens: um por linha, com rótulo opcional depois
// de espaço; # é comentário.
func LerTokens(arq string) (map[string]string, error) {
	f, err := os.Open(arq)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		campos := strings.Fields(l)
		if len(campos[0]) < TamanhoMinToken {
			return nil, fmt.Errorf("%s, linha %d: token curto demais (mínimo de %d caracteres; gere com \"pentefino central -novo-token\")", arq, n, TamanhoMinToken)
		}
		out[campos[0]] = strings.Join(campos[1:], " ")
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: nenhum token", arq)
	}
	return out, nil
}

// quem devolve o rótulo do token, comparando em tempo constante com todos.
func (s *Servidor) quem(token string) (string, bool) {
	if token == "" {
		return "", false
	}
	dado := sha256.Sum256([]byte(token))
	rotulo, ok := "", false
	for t, r := range s.Tokens {
		h := sha256.Sum256([]byte(t))
		if subtle.ConstantTimeCompare(dado[:], h[:]) == 1 {
			rotulo, ok = r, true
		}
	}
	return rotulo, ok
}

// PrefixoLeitura marca, no arquivo de tokens, o token que só abre o painel:
// "TOKEN leitura:Auditoria". Ele não envia pacote nem registra nada nos casos.
const PrefixoLeitura = "leitura:"

func soLeitura(rotulo string) bool { return strings.HasPrefix(rotulo, PrefixoLeitura) }

var reCaminhoCaso = regexp.MustCompile(`^/painel/casos/([A-Za-z0-9._-]{1,100})/(index\.html)?$`)

// mesmaOrigem recusa o POST que um navegador mandaria a pedido de outra
// página: como o painel usa autenticação básica, o navegador reenviaria a
// senha sozinho. Navegador atual informa Sec-Fetch-Site; os outros, Origin.
// Cliente que não é navegador (curl, script) não manda nenhum dos dois.
func mesmaOrigem(r *http.Request) bool {
	if v := r.Header.Get("Sec-Fetch-Site"); v != "" {
		return v == "same-origin"
	}
	if o := r.Header.Get("Origin"); o != "" {
		return o == "http://"+r.Host || o == "https://"+r.Host
	}
	return true
}

// anotar trata o formulário da página de um caso.
func (s *Servidor) anotar(w http.ResponseWriter, r *http.Request, slug, rotulo string) {
	if soLeitura(rotulo) {
		http.Error(w, "este token é só de leitura", http.StatusForbidden)
		return
	}
	if !mesmaOrigem(r) {
		http.Error(w, "pedido vindo de outra página: recusado", http.StatusForbidden)
		return
	}
	caso, ok := s.C.casoPeloSlug(slug)
	if !ok {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "formulário inválido ou grande demais", http.StatusBadRequest)
		return
	}
	err := s.C.AnotarCaso(caso.Nome, rotulo, r.PostForm.Get("acao"), r.PostForm.Get("valor"))
	var entrada ErroDeEntrada
	switch {
	case errors.As(err, &entrada):
		http.Error(w, entrada.Error(), http.StatusBadRequest)
	case err != nil:
		s.C.cfg.Log("caso %s: registro falhou: %v", caso.Nome, err)
		http.Error(w, "falha ao registrar", http.StatusInternalServerError)
	default:
		http.Redirect(w, r, "/painel/casos/"+slug+"/", http.StatusSeeOther)
	}
}

// Handler monta as rotas.
func (s *Servidor) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/saude", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/receber/", s.receber)
	if s.Painel {
		arquivos := http.StripPrefix("/painel/", http.FileServer(http.Dir(s.C.Saida())))
		mux.HandleFunc("/painel/", func(w http.ResponseWriter, r *http.Request) {
			_, senha, _ := r.BasicAuth()
			rotulo, ok := s.quem(senha)
			if !ok {
				w.Header().Set("WWW-Authenticate", `Basic realm="central de triagem", charset="UTF-8"`)
				http.Error(w, "autenticação necessária", http.StatusUnauthorized)
				return
			}
			caso := reCaminhoCaso.FindStringSubmatch(r.URL.Path)
			if r.Method == http.MethodPost && caso != nil {
				s.anotar(w, r, caso[1], rotulo)
				return
			}
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.Error(w, "só leitura", http.StatusMethodNotAllowed)
				return
			}
			// Os relatórios mostram texto vindo das máquinas coletadas: nada de
			// carregar recurso de fora nem de ser embutido em outra página.
			// Formulário só existe na página de um caso, e só para ela mesma.
			formularios := "'none'"
			if caso != nil {
				formularios = "'self'"
			}
			h := w.Header()
			h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action "+formularios)
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("Cache-Control", "no-store")
			arquivos.ServeHTTP(w, r)
		})
	}
	return mux
}

func (s *Servidor) receber(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && token == "" {
		token = t
	}
	rotulo, ok := s.quem(token)
	if !ok {
		// Mesma resposta de rota inexistente: não confirma que o serviço está aqui.
		http.NotFound(w, r)
		return
	}
	if soLeitura(rotulo) {
		http.Error(w, "este token é só de leitura", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPut {
		http.Error(w, "use PUT", http.StatusMethodNotAllowed)
		return
	}
	nome := strings.TrimPrefix(r.URL.Path, "/receber/")
	limite, ok := s.limiteDe(nome)
	if !ok {
		http.Error(w, "nome de arquivo não aceito: use o nome do pacote (.zip ou .zip.age) e dos arquivos que o acompanham (.sha256, .sig, .tsr, .p7s)", http.StatusBadRequest)
		return
	}
	if r.ContentLength > limite {
		http.Error(w, "arquivo acima do limite da central", http.StatusRequestEntityTooLarge)
		return
	}
	md5hex, err := s.gravar(nome, http.MaxBytesReader(w, r.Body, limite), r.Header.Get("Content-MD5"))
	var grande *http.MaxBytesError
	switch {
	case errors.As(err, &grande):
		http.Error(w, "arquivo acima do limite da central", http.StatusRequestEntityTooLarge)
		return
	case errors.Is(err, errMD5):
		http.Error(w, "o conteúdo recebido não confere com o Content-MD5", http.StatusBadRequest)
		return
	case errors.Is(err, errJaExiste):
		http.Error(w, "já existe na entrada um arquivo com este nome e conteúdo diferente", http.StatusConflict)
		return
	case err != nil:
		s.C.cfg.Log("recebimento de %s falhou: %v", nome, err)
		http.Error(w, "falha ao gravar", http.StatusInternalServerError)
		return
	}
	w.Header().Set("ETag", `"`+md5hex+`"`)
	w.WriteHeader(http.StatusCreated)
	if rotulo == "" {
		rotulo = "sem rótulo"
	}
	s.C.cfg.Log("recebido %s (token: %s)", nome, rotulo)
	s.C.Acordar()
}

// limiteDe valida o nome e devolve o tamanho máximo para o tipo do arquivo.
func (s *Servidor) limiteDe(nome string) (int64, bool) {
	if !reNomeRecebido.MatchString(nome) || strings.Contains(nome, "..") {
		return 0, false
	}
	switch {
	case ehPacote(nome):
		if s.MaxPacote > 0 {
			return s.MaxPacote, true
		}
		return maxPacotePadrao, true
	case strings.HasSuffix(nome, ".sha256"), strings.HasSuffix(nome, ".sig"), strings.HasSuffix(nome, ".tsr"), strings.HasSuffix(nome, ".p7s"):
		return maxAcompanhante, true
	}
	return 0, false
}

var (
	errMD5      = errors.New("md5 não confere")
	errJaExiste = errors.New("já existe")
)

// gravar escreve num temporário oculto (que a varredura ignora) e só então
// dá o nome final, para a esteira nunca ver arquivo pela metade.
func (s *Servidor) gravar(nome string, corpo io.Reader, md5Esperado string) (string, error) {
	tmp, err := os.CreateTemp(s.C.Entrada(), ".recebendo-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	h := md5.New()
	_, err = io.Copy(io.MultiWriter(tmp, h), corpo)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	soma := h.Sum(nil)
	if md5Esperado != "" && md5Esperado != base64.StdEncoding.EncodeToString(soma) {
		return "", errMD5
	}
	md5hex := hex.EncodeToString(soma)
	destino := filepath.Join(s.C.Entrada(), nome)
	// A esteira roda em outra goroutine: o nome final só é dado quando ela
	// não está listando nem retirando um conjunto da entrada.
	s.C.entradaMu.Lock()
	defer s.C.entradaMu.Unlock()
	if atual, err := md5DoArquivo(destino); err == nil {
		if atual == md5hex {
			return md5hex, nil // reenvio do mesmo arquivo (o coletor repete em caso de falha)
		}
		return "", errJaExiste
	}
	if err := os.Chmod(tmp.Name(), 0o640); err != nil {
		return "", err
	}
	return md5hex, os.Rename(tmp.Name(), destino)
}

func md5DoArquivo(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
