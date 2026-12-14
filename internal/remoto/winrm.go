package remoto

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Cliente WinRM (WS-Management, MS-WSMV) sobre HTTPS, com autenticação NTLM
// ou Basic. Abre um shell remoto, executa comandos e troca dados pela entrada
// e pela saída padrão, que é o que o disparo precisa.

const (
	nsShell      = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
	uriCmd       = nsShell + "/cmd"
	acCriar      = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create"
	acApagar     = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete"
	acComando    = nsShell + "/Command"
	acEnviar     = nsShell + "/Send"
	acReceber    = nsShell + "/Receive"
	acSinal      = nsShell + "/Signal"
	blocoEntrada = 60 * 1024 // cabe com folga no envelope de 150 KB dos Windows antigos
)

type sessaoWinRM struct {
	url, usuario, senha string
	http                *http.Client
	mu                  sync.Mutex // NTLM autentica a conexão: uma requisição por vez
	basic               bool
	impr                string
	shell               string
}

func conectarWinRM(ctx context.Context, a Alvo, cr Credenciais) (sessao, error) {
	if cr.Senha == "" {
		return nil, errors.New("WinRM pede senha: defina a variável de ambiente PENTEFINO_SENHA")
	}
	s := &sessaoWinRM{url: "https://" + a.Endereco() + "/wsman", usuario: a.Usuario, senha: cr.Senha}
	pino := strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(strings.ToLower(cr.ImpressaoTLS), "sha256:"), ":", ""))
	cfg := &tls.Config{ServerName: a.Host, MinVersion: tls.VersionTLS12}
	if cr.Inseguro || pino != "" {
		cfg.InsecureSkipVerify = true // a conferência é feita abaixo, pela impressão
	}
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		soma := sha256.Sum256(cs.PeerCertificates[0].Raw)
		s.impr = hex.EncodeToString(soma[:])
		if pino != "" && s.impr != pino {
			return fmt.Errorf("o certificado da máquina (sha256 %s) não é o esperado", s.impr)
		}
		return nil
	}
	s.http = &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1,
		IdleConnTimeout: 5 * time.Minute, ResponseHeaderTimeout: 3 * time.Minute, ForceAttemptHTTP2: false,
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}}
	corpo := `<rsp:Shell xmlns:rsp="` + nsShell + `"><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>`
	opcoes := `<w:OptionSet><w:Option Name="WINRS_NOPROFILE">TRUE</w:Option><w:Option Name="WINRS_CODEPAGE">65001</w:Option></w:OptionSet>`
	var r struct {
		ShellID string `xml:"Body>Shell>ShellId"`
	}
	if err := s.chamar(ctx, acCriar, "", opcoes, corpo, &r); err != nil {
		var ue x509.UnknownAuthorityError
		var he x509.HostnameError
		if errors.As(err, &ue) || errors.As(err, &he) || strings.Contains(err.Error(), "certificate") {
			return nil, fmt.Errorf("certificado TLS da máquina não validado (%v); informe a impressão esperada com -winrm-impressao (a recebida foi sha256 %s)", err, s.impr)
		}
		return nil, err
	}
	if r.ShellID == "" {
		return nil, errors.New("a máquina não devolveu um shell WinRM")
	}
	s.shell = r.ShellID
	return s, nil
}

func (s *sessaoWinRM) identidade() string { return "certificado TLS sha256 " + s.impr }

func (s *sessaoWinRM) fechar() {
	ctx, cancelar := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelar()
	s.chamar(ctx, acApagar, s.shell, "", "", nil)
	s.http.CloseIdleConnections()
}

func uuid() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%X-%X-%X-%X-%X", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func xmlTexto(s string) string {
	var b bytes.Buffer
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

type falhaWSMan struct {
	Codigo  string `xml:"Body>Fault>Code>Subcode>Value"`
	Motivo  string `xml:"Body>Fault>Reason>Text"`
	Detalhe struct {
		Codigo   string `xml:"Code,attr"`
		Mensagem string `xml:",innerxml"`
	} `xml:"Body>Fault>Detail>WSManFault"`
}

var erroTempoEsgotado = errors.New("tempo da operação esgotado")

// chamar envia um envelope e decodifica a resposta em "resposta".
func (s *sessaoWinRM) chamar(ctx context.Context, acao, shell, opcoes, corpo string, resposta any) error {
	seletor := ""
	if shell != "" {
		seletor = `<w:SelectorSet><w:Selector Name="ShellId">` + shell + `</w:Selector></w:SelectorSet>`
	}
	env := `<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><s:Header>` +
		`<a:To>` + xmlTexto(s.url) + `</a:To><a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>` +
		`<w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize><a:MessageID>uuid:` + uuid() + `</a:MessageID>` +
		`<w:Locale xml:lang="en-US" s:mustUnderstand="false"/><w:OperationTimeout>PT20S</w:OperationTimeout>` +
		`<w:ResourceURI s:mustUnderstand="true">` + uriCmd + `</w:ResourceURI><a:Action s:mustUnderstand="true">` + acao + `</a:Action>` +
		seletor + opcoes + `</s:Header><s:Body>` + corpo + `</s:Body></s:Envelope>`
	s.mu.Lock()
	defer s.mu.Unlock()
	status, dados, err := s.postar(ctx, []byte(env))
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		var f falhaWSMan
		xml.Unmarshal(dados, &f)
		if f.Detalhe.Codigo == "2150858793" {
			return erroTempoEsgotado
		}
		if status == http.StatusUnauthorized {
			return fmt.Errorf("a máquina recusou as credenciais de %s", s.usuario)
		}
		msg := strings.Join(strings.Fields(f.Motivo), " ")
		if msg == "" {
			msg = http.StatusText(status)
		}
		return fmt.Errorf("WinRM respondeu %d: %s", status, msg)
	}
	if resposta == nil {
		return nil
	}
	return xml.Unmarshal(dados, resposta)
}

// postar faz o POST, autenticando a conexão quando a máquina pede.
func (s *sessaoWinRM) postar(ctx context.Context, env []byte) (int, []byte, error) {
	ida := func(corpo []byte, autorizacao string) (*http.Response, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(corpo))
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
		if autorizacao != "" {
			req.Header.Set("Authorization", autorizacao)
		}
		resp, err := s.http.Do(req)
		if err != nil {
			return nil, nil, err
		}
		defer resp.Body.Close()
		dados, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		return resp, dados, err
	}
	credBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte(s.usuario+":"+s.senha))
	aut := ""
	if s.basic {
		aut = credBasic
	}
	resp, dados, err := ida(env, aut)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		if err != nil {
			return 0, nil, err
		}
		return resp.StatusCode, dados, nil
	}
	// 401: a conexão ainda não está autenticada
	ofertas := strings.ToLower(strings.Join(resp.Header.Values("WWW-Authenticate"), ","))
	switch {
	case strings.Contains(ofertas, "negotiate"):
		resp, _, err = ida(nil, "Negotiate "+base64.StdEncoding.EncodeToString(ntlmNegociar()))
		if err != nil {
			return 0, nil, err
		}
		var desafio []byte
		for _, v := range resp.Header.Values("WWW-Authenticate") {
			if strings.HasPrefix(v, "Negotiate ") {
				desafio, _ = base64.StdEncoding.DecodeString(strings.TrimPrefix(v, "Negotiate "))
			}
		}
		if resp.StatusCode != http.StatusUnauthorized || desafio == nil {
			return 0, nil, errors.New("a máquina não respondeu ao NTLM (domínio só com Kerberos? use SSH ou uma conta local)")
		}
		m3, err := ntlmAutenticar(desafio, s.usuario, s.senha)
		if err != nil {
			return 0, nil, err
		}
		resp, dados, err = ida(env, "Negotiate "+base64.StdEncoding.EncodeToString(m3))
	case strings.Contains(ofertas, "basic") && !s.basic:
		s.basic = true
		resp, dados, err = ida(env, credBasic)
	default:
		return resp.StatusCode, dados, nil
	}
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, dados, nil
}

func (s *sessaoWinRM) executar(ctx context.Context, cmd string, entrada io.Reader, saida, erros io.Writer) error {
	opcoes := `<w:OptionSet><w:Option Name="WINRS_CONSOLEMODE_STDIN">FALSE</w:Option><w:Option Name="WINRS_SKIP_CMD_SHELL">FALSE</w:Option></w:OptionSet>`
	var rc struct {
		ID string `xml:"Body>CommandResponse>CommandId"`
	}
	corpo := `<rsp:CommandLine xmlns:rsp="` + nsShell + `"><rsp:Command>` + xmlTexto(cmd) + `</rsp:Command></rsp:CommandLine>`
	if err := s.chamar(ctx, acComando, s.shell, opcoes, corpo, &rc); err != nil {
		return err
	}
	if rc.ID == "" {
		return errors.New("a máquina não iniciou o comando")
	}
	terminou := false
	defer func() {
		if !terminou {
			c, cancelar := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancelar()
			s.chamar(c, acSinal, s.shell, "", `<rsp:Signal xmlns:rsp="`+nsShell+`" CommandId="`+rc.ID+`"><rsp:Code>`+nsShell+`/signal/terminate</rsp:Code></rsp:Signal>`, nil)
		}
	}()
	enviar := func(b []byte, fim bool) error {
		attr := ""
		if fim {
			attr = ` End="true"`
		}
		return s.chamar(ctx, acEnviar, s.shell, "", `<rsp:Send xmlns:rsp="`+nsShell+`"><rsp:Stream Name="stdin" CommandId="`+rc.ID+`"`+attr+`>`+base64.StdEncoding.EncodeToString(b)+`</rsp:Stream></rsp:Send>`, nil)
	}
	if entrada != nil {
		buf := make([]byte, blocoEntrada)
		for {
			n, err := io.ReadFull(entrada, buf)
			fim := err == io.EOF || err == io.ErrUnexpectedEOF
			if err != nil && !fim {
				return err
			}
			if e := enviar(buf[:n], fim); e != nil {
				return fmt.Errorf("envio de dados: %w", e)
			}
			if fim {
				break
			}
		}
	} else if err := enviar(nil, true); err != nil {
		return fmt.Errorf("fechamento da entrada: %w", err)
	}
	var cauda caudaTexto
	for {
		var rr struct {
			Fluxos []struct {
				Nome  string `xml:"Name,attr"`
				Dados string `xml:",chardata"`
			} `xml:"Body>ReceiveResponse>Stream"`
			Estado struct {
				Estado string `xml:"State,attr"`
				Codigo *int   `xml:"ExitCode"`
			} `xml:"Body>ReceiveResponse>CommandState"`
		}
		err := s.chamar(ctx, acReceber, s.shell, "", `<rsp:Receive xmlns:rsp="`+nsShell+`"><rsp:DesiredStream CommandId="`+rc.ID+`">stdout stderr</rsp:DesiredStream></rsp:Receive>`, &rr)
		if errors.Is(err, erroTempoEsgotado) {
			continue // o comando ainda está rodando, sem saída nova
		}
		if err != nil {
			return err
		}
		for _, f := range rr.Fluxos {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(f.Dados))
			if err != nil {
				return fmt.Errorf("saída do comando corrompida: %w", err)
			}
			switch {
			case f.Nome == "stdout" && saida != nil:
				if _, err := saida.Write(b); err != nil {
					return err
				}
			case f.Nome == "stderr":
				cauda.Write(b)
				if erros != nil {
					erros.Write(b)
				}
			}
		}
		if strings.HasSuffix(rr.Estado.Estado, "/Done") {
			terminou = true
			if rr.Estado.Codigo != nil && *rr.Estado.Codigo != 0 {
				return erroSaida{*rr.Estado.Codigo, cauda.String()}
			}
			return nil
		}
	}
}
