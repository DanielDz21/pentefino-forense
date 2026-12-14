package remoto

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Credenciais reúne o que autentica a estação nas máquinas.
type Credenciais struct {
	ChaveSSH        string // arquivo da chave privada; vazio usa o agente SSH e as chaves padrão
	Senha           string // senha (SSH e WinRM); vem de variável de ambiente, nunca da linha de comando
	HostsConhecidos string // arquivo known_hosts; vazio usa ~/.ssh/known_hosts
	AceitarNova     bool   // aceita e registra a chave de máquina ainda desconhecida
	Inseguro        bool   // WinRM: não valida o certificado TLS (só laboratório)
	ImpressaoTLS    string // WinRM: SHA-256 do certificado esperado (para certificado autoassinado)
}

// sessao executa comandos numa máquina remota.
type sessao interface {
	// executar roda o comando; devolve erroSaida quando ele termina com código diferente de zero.
	executar(ctx context.Context, cmd string, entrada io.Reader, saida, erros io.Writer) error
	identidade() string // como a máquina provou quem é (impressão da chave ou do certificado)
	fechar()
}

type erroSaida struct {
	codigo int
	erros  string
}

func (e erroSaida) Error() string {
	if e.erros != "" {
		return fmt.Sprintf("código de saída %d: %s", e.codigo, e.erros)
	}
	return fmt.Sprintf("código de saída %d", e.codigo)
}

var travaHosts sync.Mutex

type sessaoSSH struct {
	c    *ssh.Client
	impr string
}

func conectarSSH(ctx context.Context, a Alvo, cr Credenciais) (sessao, error) {
	var metodos []ssh.AuthMethod
	var signers []ssh.Signer
	arquivos := []string{cr.ChaveSSH}
	if cr.ChaveSSH == "" {
		arquivos = nil
		if casa, err := os.UserHomeDir(); err == nil {
			for _, n := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
				arquivos = append(arquivos, filepath.Join(casa, ".ssh", n))
			}
		}
	}
	for _, arq := range arquivos {
		b, err := os.ReadFile(arq)
		if err != nil {
			if cr.ChaveSSH != "" {
				return nil, fmt.Errorf("chave SSH: %w", err)
			}
			continue
		}
		s, err := ssh.ParsePrivateKey(b)
		if err != nil {
			if cr.ChaveSSH != "" {
				return nil, fmt.Errorf("chave SSH %s: %v (chave protegida por senha: carregue-a no agente com ssh-add)", arq, err)
			}
			continue
		}
		signers = append(signers, s)
	}
	if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" && cr.ChaveSSH == "" {
		if conn, err := net.Dial("unix", sock); err == nil {
			defer conn.Close()
			if ss, err := agent.NewClient(conn).Signers(); err == nil {
				signers = append(ss, signers...)
			}
		}
	}
	if len(signers) > 0 {
		metodos = append(metodos, ssh.PublicKeys(signers...))
	}
	if cr.Senha != "" {
		metodos = append(metodos, ssh.Password(cr.Senha))
	}
	if len(metodos) == 0 {
		return nil, errors.New("sem credencial SSH: informe -chave-ssh, carregue a chave no agente ou defina PENTEFINO_SENHA")
	}
	s := &sessaoSSH{}
	cfg := &ssh.ClientConfig{User: a.Usuario, Auth: metodos, Timeout: 20 * time.Second,
		HostKeyCallback: s.conferirChave(cr)}
	d := net.Dialer{Timeout: cfg.Timeout}
	conn, err := d.DialContext(ctx, "tcp", a.Endereco())
	if err != nil {
		return nil, err
	}
	cc, chans, reqs, err := ssh.NewClientConn(conn, a.Endereco(), cfg)
	if err != nil {
		conn.Close()
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, fmt.Errorf("a máquina recusou as credenciais de %s", a.Usuario)
		}
		return nil, err
	}
	s.c = ssh.NewClient(cc, chans, reqs)
	return s, nil
}

// conferirChave valida a chave da máquina contra o known_hosts. Chave que
// mudou é sempre recusada; chave desconhecida só passa com AceitarNova, e é
// então gravada no arquivo.
func (s *sessaoSSH) conferirChave(cr Credenciais) ssh.HostKeyCallback {
	return func(host string, remoto net.Addr, chave ssh.PublicKey) error {
		s.impr = ssh.FingerprintSHA256(chave)
		arq := cr.HostsConhecidos
		if arq == "" {
			casa, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			arq = filepath.Join(casa, ".ssh", "known_hosts")
		}
		travaHosts.Lock()
		defer travaHosts.Unlock()
		if _, err := os.Stat(arq); err != nil {
			if !cr.AceitarNova {
				return fmt.Errorf("não há %s para conferir a chave da máquina (%s); conecte uma vez com ssh ou use -aceitar-chave-nova", arq, s.impr)
			}
			if err := os.MkdirAll(filepath.Dir(arq), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(arq, nil, 0o600); err != nil {
				return err
			}
		}
		conferir, err := knownhosts.New(arq)
		if err != nil {
			return fmt.Errorf("%s: %w", arq, err)
		}
		err = conferir(host, remoto, chave)
		var ke *knownhosts.KeyError
		switch {
		case err == nil:
			return nil
		case errors.As(err, &ke) && len(ke.Want) > 0:
			return fmt.Errorf("A CHAVE DA MÁQUINA MUDOU (recebida %s; a registrada em %s é outra). Pode ser reinstalação ou interceptação: confira antes de continuar", s.impr, arq)
		case errors.As(err, &ke) && cr.AceitarNova:
			f, err := os.OpenFile(arq, os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			defer f.Close()
			_, err = fmt.Fprintln(f, knownhosts.Line([]string{knownhosts.Normalize(host)}, chave))
			s.impr += " (aceita e registrada nesta execução)"
			return err
		case errors.As(err, &ke):
			return fmt.Errorf("máquina desconhecida (chave %s): confira a impressão e conecte uma vez com ssh, ou use -aceitar-chave-nova", s.impr)
		}
		return err
	}
}

func (s *sessaoSSH) identidade() string { return "chave SSH " + s.impr }
func (s *sessaoSSH) fechar()            { s.c.Close() }

func (s *sessaoSSH) executar(ctx context.Context, cmd string, entrada io.Reader, saida, erros io.Writer) error {
	se, err := s.c.NewSession()
	if err != nil {
		return err
	}
	defer se.Close()
	var cauda caudaTexto
	se.Stdin, se.Stdout = entrada, saida
	if erros != nil {
		se.Stderr = io.MultiWriter(erros, &cauda)
	} else {
		se.Stderr = &cauda
	}
	fim := make(chan error, 1)
	go func() { fim <- se.Run(cmd) }()
	select {
	case <-ctx.Done():
		se.Signal(ssh.SIGTERM)
		se.Close()
		return ctx.Err()
	case err := <-fim:
		var ee *ssh.ExitError
		if errors.As(err, &ee) {
			return erroSaida{ee.ExitStatus(), cauda.String()}
		}
		return err
	}
}

// caudaTexto guarda o fim da saída de erro, para a mensagem.
type caudaTexto struct {
	mu sync.Mutex
	b  []byte
}

func (c *caudaTexto) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.b = append(c.b, p...)
	if len(c.b) > 600 {
		c.b = c.b[len(c.b)-600:]
	}
	return len(p), nil
}

func (c *caudaTexto) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(strings.Fields(string(c.b)), " ")
}
