package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/analysis"
	"github.com/DanielDz21/pentefino-forense/internal/assinatura"
	"github.com/DanielDz21/pentefino-forense/internal/central"
	"github.com/DanielDz21/pentefino-forense/internal/cifra"
)

// cmdCentral sobe a central: recebe pacotes (pasta vigiada e, se pedido,
// HTTP), confere, analisa, consolida e avisa.
func cmdCentral(args []string) error {
	fs := flag.NewFlagSet("central", flag.ExitOnError)
	pasta := fs.String("pasta", "", "pasta da central (obrigatório); os pacotes chegam em <pasta>/entrada e os relatórios saem em <pasta>/saida")
	novoToken := fs.Bool("novo-token", false, "só gera um token aleatório para o arquivo de tokens e sai")
	escutar := fs.String("escutar", "", "endereço para receber pacotes por HTTP (ex.: :8443); vazio só vigia a pasta")
	tlsCert := fs.String("tls-cert", "", "certificado TLS (PEM)")
	tlsChave := fs.String("tls-chave", "", "chave do certificado TLS (PEM)")
	semTLS := fs.Bool("sem-tls", false, "aceita escutar sem TLS fora de 127.0.0.1; só atrás de um proxy que faça o TLS")
	tokens := fs.String("token-arquivo", "", "arquivo com os tokens aceitos, um por linha, com rótulo opcional depois de um espaço (com -escutar); rótulo começado por \"leitura:\" faz o token só abrir o painel")
	painel := fs.Bool("painel", false, "serve os relatórios e os casos em /painel/ (a senha é um token); a única escrita é o registro de estado, responsável e anotação na página de um caso")
	maxGB := fs.Int64("max-pacote-gb", 8, "tamanho máximo de um pacote recebido por HTTP")
	chaveCifragem := fs.String("chave-cifragem", "", "chave privada de cifragem, para abrir os pacotes .age")
	chavePublica := fs.String("chave-publica", "", "chave pública de assinatura da equipe: só aceita pacote assinado por ela")
	ioc := fs.String("ioc", "", "arquivo com indicadores (hashes, IPs, domínios)")
	sigmaDir := fs.String("sigma", "", "pasta com regras Sigma adicionais (.yml)")
	semSigma := fs.Bool("sem-sigma", false, "não aplicar regras Sigma")
	regras := fs.String("regras", "", "pasta com regras de achado da equipe (*.yaml)")
	falsoPos := registrarFalsoPositivo(fs, true)
	avisar := fs.String("avisar", "", "URL de webhook que recebe um POST JSON ({\"text\": ...}) quando um pacote merece atenção")
	avisarDe := fs.String("avisar-a-partir", "alta", "nível mínimo do pacote analisado para avisar: media, alta ou critica (quarentena e erro sempre avisam)")
	avisarCampos := fs.Bool("avisar-campos", false, "inclui no aviso o objeto \"pentefino\" com os dados estruturados")
	linkBase := fs.String("endereco-publico", "", "endereço pelo qual a equipe abre o painel (ex.: https://pentefino.exemplo:8443), para o link do relatório no aviso")
	intervalo := fs.Duration("intervalo", 15*time.Second, "intervalo entre varreduras da pasta de entrada")
	espera := fs.Duration("espera", 20*time.Second, "tempo que os arquivos de um pacote precisam ficar parados antes de serem tratados")
	semConsolidar := fs.Bool("sem-consolidar", false, "não refazer o consolidado entre máquinas a cada pacote")
	_ = fs.Parse(args)

	if *novoToken {
		t, err := central.NovoToken()
		if err != nil {
			return err
		}
		fmt.Println(t)
		return nil
	}
	if *pasta == "" {
		fs.Usage()
		return errors.New("informe -pasta")
	}
	lg := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)
	cfg := central.Config{
		Pasta: *pasta, Versao: version, Espera: *espera, Intervalo: *intervalo, SemConsolidar: *semConsolidar,
		Analise: analysis.Opcoes{IOC: *ioc, Sigma: *sigmaDir, SemSigma: *semSigma, Regras: *regras},
		Log:     lg.Printf,
	}
	falsoPos.aplicar(&cfg.Analise)
	// Erro de configuração aparece na partida, não no primeiro pacote.
	if cfg.Analise.Regras != "" {
		if _, err := analysis.CarregarRegrasEquipe(cfg.Analise.Regras); err != nil {
			return fmt.Errorf("regras da equipe:\n%w", err)
		}
	}
	if cfg.Analise.Excecoes != "" {
		if _, err := analysis.CarregarExcecoes(cfg.Analise.Excecoes); err != nil {
			return fmt.Errorf("exceções da equipe:\n%w", err)
		}
	}
	if *chaveCifragem != "" {
		ids, err := cifra.Identidades(*chaveCifragem)
		if err != nil {
			return fmt.Errorf("-chave-cifragem: %w", err)
		}
		cfg.Identidades = ids
	}
	if *chavePublica != "" {
		pub, err := assinatura.LerPublica(*chavePublica)
		if err != nil {
			return fmt.Errorf("-chave-publica: %w", err)
		}
		cfg.ChavePublica = pub
	}
	if *avisar != "" {
		if err := central.ValidarURLDoAviso(*avisar); err != nil {
			return err
		}
		nivel, ok := map[string]analysis.Severidade{"media": analysis.Media, "média": analysis.Media, "alta": analysis.Alta, "critica": analysis.Critica, "crítica": analysis.Critica}[*avisarDe]
		if !ok {
			return errors.New("-avisar-a-partir: use media, alta ou critica")
		}
		cfg.Aviso = &central.Aviso{URL: *avisar, APartirDe: nivel, Campos: *avisarCampos, LinkBase: *linkBase}
	}
	c, err := central.Nova(cfg)
	if err != nil {
		return err
	}
	ctx, parar := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer parar()

	var srv *http.Server
	erroHTTP := make(chan error, 1)
	if *escutar != "" {
		if *tokens == "" {
			return errors.New("-escutar exige -token-arquivo (gere tokens com \"pentefino central -novo-token\")")
		}
		tks, err := central.LerTokens(*tokens)
		if err != nil {
			return err
		}
		comTLS := *tlsCert != "" || *tlsChave != ""
		if comTLS && (*tlsCert == "" || *tlsChave == "") {
			return errors.New("informe -tls-cert e -tls-chave juntos")
		}
		if !comTLS && !*semTLS && !soLocal(*escutar) {
			return errors.New("sem TLS a central só escuta em 127.0.0.1: informe -tls-cert e -tls-chave, ou -sem-tls se houver um proxy fazendo o TLS")
		}
		s := &central.Servidor{C: c, Tokens: tks, MaxPacote: *maxGB << 30, Painel: *painel}
		srv = &http.Server{
			Addr: *escutar, Handler: s.Handler(),
			ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10,
			TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			ErrorLog:  log.New(os.Stdout, "http: ", log.LstdFlags|log.LUTC),
		}
		go func() {
			var err error
			if comTLS {
				err = srv.ListenAndServeTLS(*tlsCert, *tlsChave)
			} else {
				err = srv.ListenAndServe()
			}
			if !errors.Is(err, http.ErrServerClosed) {
				erroHTTP <- err
			}
		}()
		esquema := "http"
		if comTLS {
			esquema = "https"
		}
		lg.Printf("recebendo por %s em %s (%d token(s)); nos coletores: -enviar '%s://<este servidor>%s/receber/{arquivo}?token=<token>'", esquema, *escutar, len(tks), esquema, portaDe(*escutar))
	} else if *painel {
		return errors.New("-painel exige -escutar")
	}
	lg.Printf("central em %s: vigiando %s a cada %s", *pasta, c.Entrada(), *intervalo)
	feito := make(chan struct{})
	go func() { c.Rodar(ctx); close(feito) }()
	select {
	case err = <-erroHTTP:
		parar()
	case <-ctx.Done():
	}
	if srv != nil {
		fim, cancelar := context.WithTimeout(context.Background(), 20*time.Second)
		_ = srv.Shutdown(fim)
		cancelar()
	}
	<-feito
	lg.Printf("central encerrada")
	return err
}

func soLocal(endereco string) bool {
	host, _, err := net.SplitHostPort(endereco)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

func portaDe(endereco string) string {
	if _, porta, err := net.SplitHostPort(endereco); err == nil && porta != "" {
		return ":" + porta
	}
	return ""
}
