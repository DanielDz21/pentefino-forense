// Comando triagem: coletor de triagem forense para endpoints Windows e Linux.
//
// Uso:
//
//	pentefino coletar -caso INC-2027-001 -responsavel "Nome" -saida E:\coletas
//	pentefino verificar E:\coletas\HOST_20270115T120000Z.zip
//	pentefino listar [-so windows|linux] [-perfil completo]
package main

import (
	"context"
	"crypto/ed25519"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/analysis"
	"github.com/DanielDz21/pentefino-forense/internal/assinatura"
	"github.com/DanielDz21/pentefino-forense/internal/cifra"
	"github.com/DanielDz21/pentefino-forense/internal/collector"
	"github.com/DanielDz21/pentefino-forense/internal/envio"
	"github.com/DanielDz21/pentefino-forense/internal/evidence"

	"filippo.io/age"
)

const toolName = "pentefino-forense"

// version é definido na compilação: -ldflags "-X main.version=v0.1.0"
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		// Duplo clique, ou "pentefino" sozinho num terminal: o assistente conduz a coleta.
		if entradaInterativa() {
			if err := cmdAssistente(nil, true); err != nil {
				fmt.Fprintln(os.Stderr, "erro:", err)
				os.Exit(1)
			}
			return
		}
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "assistente":
		err = cmdAssistente(os.Args[2:], false)
	case "coletar":
		err = cmdCollect(os.Args[2:])
	case "verificar":
		err = cmdVerify(os.Args[2:])
	case "listar":
		err = cmdList(os.Args[2:])
	case "perfis":
		err = cmdPerfis(os.Args[2:])
	case "analisar":
		err = cmdAnalyze(os.Args[2:])
	case "remoto":
		err = cmdRemoto(os.Args[2:])
	case "consolidar":
		err = cmdConsolidar(os.Args[2:])
	case "central":
		err = cmdCentral(os.Args[2:])
	case "conter":
		err = cmdConter(os.Args[2:], os.Stdin)
	case "explicar":
		err = cmdExplicar(os.Args[2:], os.Stdin)
	case "exportar":
		err = cmdExportar(os.Args[2:])
	case "enviar":
		err = cmdEnviar(os.Args[2:])
	case "decifrar":
		err = cmdDecifrar(os.Args[2:])
	case "chaves":
		err = cmdKeys(os.Args[2:])
	case "assinar":
		err = cmdSign(os.Args[2:])
	case "interpretar":
		err = cmdInterpretar(os.Args[2:])
	case "regras":
		err = cmdRegras(os.Args[2:])
	case "excecoes", "exceções":
		err = cmdExcecoes(os.Args[2:])
	case "hashes":
		err = cmdHashes(os.Args[2:])
	case "simbolos", "símbolos":
		err = cmdSimbolos(os.Args[2:])
	case "definicoes", "definições":
		err = cmdDefinicoes(os.Args[2:])
	case "versao", "-v", "--version":
		fmt.Println(toolName, version, runtime.GOOS+"/"+runtime.GOARCH)
	case "ajuda", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `%s %s: triagem forense automatizada para endpoints Windows e Linux

Comandos:
  assistente  conduz a coleta com perguntas simples (é o que abre com duplo clique, sem argumentos)
  coletar     executa a coleta no equipamento atual
  verificar   confere a integridade de uma coleta (pasta ou .zip)
  analisar    gera relatório de triagem, linha do tempo e rascunho ANPD de uma coleta
  remoto      coleta em várias máquinas por SSH ou WinRM, em paralelo, sem deixar o binário nelas
  consolidar  cruza as coletas de várias máquinas: ordem de risco, itens raros e indicadores por máquina
  conter      depois da coleta selada: isola a rede, bloqueia conta ou suspende processo, com registro e modo de desfazer
  explicar    opcional: pede a um modelo de linguagem (local, por padrão) uma explicação dos achados, com os nomes trocados por apelidos
  exportar    grava a linha do tempo para Timesketch, Elastic/OpenSearch/Wazuh (ECS), l2tcsv e bodyfile
  enviar      manda um pacote para uma URL pré-assinada (S3, MinIO, Azure, GCS) ou pasta de rede
  decifrar    abre um pacote cifrado (.zip.age) com a chave privada da equipe
  central     fica rodando na máquina da equipe: recebe os pacotes, confere, analisa, consolida e avisa
  regras      valida regras de achado da equipe (YAML) e mostra o que elas achariam numa coleta
  excecoes    valida o arquivo de exceções da equipe e mostra o que ele aceitaria numa coleta
  hashes      gera a lista de hashes conhecidos a partir da coleta de uma máquina limpa
  simbolos    prepara os símbolos do kernel do Windows para a análise da imagem de memória
  chaves      gera o par de chaves para assinar pacotes de evidência
  assinar     assina um pacote e, opcionalmente, obtém carimbo do tempo (RFC 3161)
  interpretar lê .evtx, .pf e hives do registro avulsos e escreve JSON (um objeto por linha)
  listar      mostra os artefatos coletados por sistema e perfil
  perfis      mostra os perfis por cenário e as perguntas que cada um responde
  definicoes  exporta ou valida as definições de artefatos (YAML)
  versao      mostra a versão

Use "pentefino <comando> -h" para ver as opções de cada comando.
`, toolName, version)
}

func parseProfile(s string) (collector.Profile, error) {
	switch strings.ToLower(s) {
	case "rapido", "rápido":
		return collector.Rapido, nil
	case "completo":
		return collector.Completo, nil
	}
	return 0, fmt.Errorf("perfil inválido %q (use rapido, completo ou um perfil por cenário; veja \"pentefino perfis\")", s)
}

// resolverPerfil aceita rapido, completo ou o id de um perfil por cenário
// (embutido ou da pasta de definições da equipe).
func resolverPerfil(nome, defs string) (collector.Profile, *collector.PerfilCenario, error) {
	if p, err := parseProfile(nome); err == nil {
		return p, nil, nil
	}
	perfis, err := collector.CarregarPerfis(defs)
	if err != nil {
		return 0, nil, fmt.Errorf("perfis por cenário: %w", err)
	}
	if c, ok := collector.AcharPerfil(perfis, nome); ok {
		return collector.Completo, c, nil
	}
	_, err = parseProfile(nome)
	return 0, nil, err
}

func nomePerfil(p collector.Profile, c *collector.PerfilCenario) string {
	if c != nil {
		return c.ID
	}
	return p.String()
}

const tsaPadrao = "http://timestamp.digicert.com"

func cmdCollect(args []string) (err error) {
	fs := flag.NewFlagSet("coletar", flag.ExitOnError)
	caseID := fs.String("caso", "", "identificador do caso/incidente (obrigatório)")
	examiner := fs.String("responsavel", "", "nome de quem executa a coleta (obrigatório)")
	out := fs.String("saida", ".", "pasta de destino; prefira mídia externa ou compartilhamento de rede")
	profile := fs.String("perfil", "rapido", "rapido | completo | perfil por cenário (ransomware, vazamento, conta-comprometida, servidor-web, volateis; veja \"pentefino perfis\")")
	notes := fs.String("obs", "", "observações para a cadeia de custódia")
	maxMB := fs.Int64("max-arquivo", 512, "tamanho máximo, em MB, de cada arquivo copiado ou com hash calculado")
	timeout := fs.Duration("timeout", 2*time.Minute, "tempo limite padrão por artefato")
	noZip := fs.Bool("sem-zip", false, "não empacotar a coleta em .zip")
	diretoNoZip := fs.Bool("direto-no-zip", false, "grava os artefatos direto no .zip, sem a pasta aberta ao lado: escreve bem menos no destino (pendrive lento, pasta de rede); se a coleta for interrompida à força, o pacote fica incompleto")
	analisar := fs.Bool("analisar", true, "gerar o relatório de triagem ao final (fora do pacote de evidência)")
	base := fs.String("base", "", "coleta de linha de base para comparação no relatório (pasta ou .zip)")
	regras := fs.String("regras", "", "pasta com regras de achado da equipe (*.yaml), aplicadas no relatório; formato em docs/REGRAS.md")
	falsoPos := registrarFalsoPositivo(fs, false) // sem consulta online: nada de rede na coleta além do pedido
	chave := fs.String("chave", "", "chave privada (pentefino chaves) para assinar o pacote ao final")
	certificado := fs.String("certificado", "", descCertificado+"; o relatório técnico em PDF também sai assinado")
	memoria := fs.String("memoria", "", "captura a RAM antes de tudo com ferramenta externa: caminho do AVML/WinPmem ou \"auto\" (procura ao lado do triagem)")
	tsa := fs.String("tsa", "", "URL de carimbo do tempo RFC 3161 (\"padrao\" = "+tsaPadrao+"); requer internet")
	defs := fs.String("definicoes", "", "pasta com definições de artefatos da equipe (*.yaml), somadas às embutidas")
	maxTotal := fs.Int64("max-total", 0, "tamanho máximo, em MB, da coleta inteira (0 = sem limite); o corte fica no manifesto")
	cifrar := fs.String("cifrar", "", "chave pública de cifragem da equipe (age1... ou arquivo, de \"pentefino chaves -cifragem\"): o pacote sai cifrado (.zip.age) e as cópias em claro são apagadas")
	enviar := fs.String("enviar", "", "ao final, envia o pacote: URL https pré-assinada para PUT (S3, MinIO, Azure Blob, GCS; use {arquivo} no caminho para mandar também hash e assinatura) ou pasta de rede")
	enviarHTTP := fs.Bool("enviar-http", false, "aceita destino http://, sem TLS (só para laboratório)")
	disparadoPor := fs.String("disparado-por", "", "quem disparou a coleta à distância (preenchido pelo \"pentefino remoto\"); vai para a cadeia de custódia")
	amostras := fs.String("amostras", "", "copia os arquivos apontados pelos achados de severidade alta ou crítica para um pacote à parte, cifrado com esta chave pública de cifragem (age1... ou arquivo, de \"pentefino chaves -cifragem\")")
	raiz := fs.String("raiz", "", "coleta de um disco montado nesta pasta (máquina desligada ou imagem), em vez da máquina atual; só os artefatos que são arquivos")
	soDisco := fs.String("so", "", "com -raiz: sistema do disco (windows | linux); por padrão, é detectado")
	hostDisco := fs.String("host", "", "com -raiz: nome da máquina de origem do disco, para o manifesto")
	silencioso := fs.Bool("silencioso", false, "não escreve no console (para disparo por GPO, Intune ou agendador); o progresso fica em coleta.log")
	_ = fs.Parse(args)
	var priv ed25519.PrivateKey
	if *chave != "" {
		if priv, err = assinatura.LerPrivada(*chave); err != nil {
			return fmt.Errorf("chave de assinatura: %w", err)
		}
	}
	if *certificado != "" {
		// aberto antes da coleta: senha errada ou certificado vencido não podem aparecer só no fim
		if certAnalise, err = lerCertificadoICP(*certificado); err != nil {
			return err
		}
		tsaAnalise = *tsa
	}

	if *diretoNoZip && *noZip {
		return fmt.Errorf("-direto-no-zip não combina com -sem-zip")
	}
	if *enviar != "" && *noZip {
		return fmt.Errorf("-enviar não combina com -sem-zip: o que é enviado é o pacote")
	}
	var destinatarios []age.Recipient
	var chavesCifra []string
	if *cifrar != "" {
		if *noZip {
			return fmt.Errorf("-cifrar não combina com -sem-zip: o que é cifrado é o pacote")
		}
		if destinatarios, chavesCifra, err = cifra.Destinatarios(*cifrar); err != nil {
			return err
		}
		// O relatório ficaria em claro ao lado do pacote cifrado; só sai se for pedido.
		pediuAnalise := false
		fs.Visit(func(f *flag.Flag) { pediuAnalise = pediuAnalise || f.Name == "analisar" })
		if !pediuAnalise {
			*analisar = false
		}
	}

	var chavesAmostras []age.Recipient
	if *amostras != "" {
		if !*analisar {
			return fmt.Errorf("-amostras depende da análise: os arquivos a copiar são os que os achados apontam")
		}
		if chavesAmostras, _, err = cifra.Destinatarios(*amostras); err != nil {
			return fmt.Errorf("-amostras: %w", err)
		}
	}

	if strings.TrimSpace(*caseID) == "" || strings.TrimSpace(*examiner) == "" {
		return fmt.Errorf("-caso e -responsavel são obrigatórios (registro de cadeia de custódia)")
	}
	prof, cenario, err := resolverPerfil(*profile, *defs)
	if err != nil {
		return err
	}
	// Disco montado: o sistema e o nome são os do disco, não os desta máquina.
	sistema := runtime.GOOS
	host, _ := os.Hostname()
	maquinaDaColeta := ""
	if *raiz != "" {
		if *memoria != "" {
			return fmt.Errorf("-memoria não combina com -raiz: um disco montado não tem memória a capturar")
		}
		abs, err := filepath.Abs(*raiz)
		if err != nil {
			return err
		}
		if st, err := os.Stat(abs); err != nil || !st.IsDir() {
			return fmt.Errorf("-raiz: %s não é uma pasta acessível", abs)
		}
		*raiz = abs
		if sistema = *soDisco; sistema == "" {
			if sistema, err = collector.DetectarSistemaDoDisco(abs); err != nil {
				return err
			}
		} else if sistema != "windows" && sistema != "linux" {
			return fmt.Errorf("-so: use windows ou linux")
		}
		maquinaDaColeta = host
		host = *hostDisco
		if host == "" && sistema == "linux" {
			host = collector.HostDoDisco(abs)
		}
		if host == "" {
			host = "disco-montado"
		}
	} else if *soDisco != "" || *hostDisco != "" {
		return fmt.Errorf("-so e -host só valem com -raiz")
	}
	arts, fontes, err := collector.Carregar(sistema, *defs)
	if err != nil {
		return fmt.Errorf("definições de artefatos: %w", err)
	}

	if *memoria != "" {
		ram, err := ramArtifact(*memoria)
		if err != nil {
			return err
		}
		arts = append(append([]collector.Artifact{ram}, apoioDaMemoria()...), arts...)
	}

	start := time.Now().UTC()
	dirName := fmt.Sprintf("%s_%s_%s", safe(host), safe(*caseID), start.Format("20060102T150405Z"))
	dir := filepath.Join(*out, dirName)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	logFile, err := os.OpenFile(filepath.Join(dir, evidence.LogFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer logFile.Close()
	var console io.Writer = os.Stdout
	if *silencioso {
		console = io.Discard
		// Mensagens de etapas posteriores (análise, assinatura) também somem do console.
		if dn, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0); err == nil {
			os.Stdout = dn
		}
	}
	logger := log.New(io.MultiWriter(console, logFile), "", 0)
	lg := &utcLogger{l: logger}

	exe, _ := os.Executable()
	toolSum, _, _ := evidence.HashFile(exe)
	runAs := ""
	if u, err := user.Current(); err == nil {
		runAs = u.Username
	}
	zone, _ := time.Now().Zone()
	m := &evidence.Manifest{
		Tool: toolName, Version: version, ToolSHA256: toolSum,
		CaseID: *caseID, Examiner: *examiner, Notes: *notes,
		Hostname: host, OS: sistema, Arch: runtime.GOARCH, DiscoMontado: *raiz, MaquinaDaColeta: maquinaDaColeta,
		RunAsUser: runAs, Privileged: isPrivileged(), Profile: nomePerfil(prof, cenario),
		LocalTZ: zone, Started: start, Definicoes: fontes, DisparadoPor: *disparadoPor,
	}

	lg.Printf("%s %s | caso %s | responsável %s", toolName, version, *caseID, *examiner)
	if cenario != nil {
		m.ProfileDescription, m.ProfileQuestions = cenario.Descricao, cenario.Perguntas
	}
	lg.Printf("host %s (%s/%s) | perfil %s | privilegiado: %v", host, sistema, runtime.GOARCH, m.Profile, m.Privileged)
	if *raiz != "" {
		m.Arch = "desconhecida"
		lg.Printf("DISCO MONTADO em %s, lido na máquina %s: só os artefatos que são arquivos; processos, conexões e comandos ficam de fora", *raiz, maquinaDaColeta)
	}
	if cenario != nil {
		lg.Printf("perfil por cenário (%s): %s", cenario.Fonte, cenario.Descricao)
	}
	lg.Printf("sha256 da ferramenta: %s", toolSum)
	lg.Printf("destino: %s", dir)
	for _, f := range fontes {
		if f.Externa {
			lg.Printf("definições externas: %s (sha256 %s)", f.Arquivo, f.SHA256)
		}
	}
	for _, k := range chavesCifra {
		lg.Printf("o pacote será cifrado para a chave pública %s", k)
	}
	if !m.Privileged {
		lg.Printf("AVISO: sem privilégio administrativo; artefatos que exigem privilégio serão ignorados")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	r := &collector.Runner{
		Dir: dir, Manifest: m, Log: lg, DefaultTimeout: *timeout, MaxTotal: *maxTotal << 20,
		Env: collector.Env{OS: sistema, Raiz: *raiz, Profile: prof, Privileged: m.Privileged, MaxFileSize: *maxMB << 20, OutDir: dir, Cenario: cenario},
	}
	if *diretoNoZip {
		// A pasta fica só com o registro, o manifesto e o que uma ferramenta
		// externa precisar gravar; no fim tudo vai para o pacote e ela some.
		if r.Pacote, err = evidence.NovoEmpacotador(dir); err != nil {
			return fmt.Errorf("criando o pacote: %w", err)
		}
		lg.Printf("artefatos gravados direto no pacote %s", r.Pacote.Caminho())
	}
	r.Run(ctx, arts)

	m.Finished = time.Now().UTC()
	if err := m.Write(dir); err != nil {
		return fmt.Errorf("gravando manifesto: %w", err)
	}
	manSum, _, err := evidence.HashFile(filepath.Join(dir, evidence.ManifestFile))
	if err != nil {
		return err
	}
	if err := evidence.WriteCustody(dir, m, manSum); err != nil {
		return err
	}
	c := m.Counts()
	lg.Printf("concluído em %s: %d ok, %d parciais, %d falhas, %d indisponíveis, %d ignorados",
		m.Finished.Sub(m.Started).Round(time.Second), c[evidence.StatusOK], c[evidence.StatusParcial],
		c[evidence.StatusFalha], c[evidence.StatusIndisponivel], c[evidence.StatusIgnorado])
	lg.Printf("sha256 do manifesto: %s", manSum)

	alvo := dir
	if !*noZip {
		logFile.Close() // o log entra no pacote; mensagens seguintes vão só ao console
		var zipPath, zipSum string
		if r.Pacote != nil {
			zipPath = r.Pacote.Caminho()
			if err = r.Pacote.AcrescentarPasta(dir); err == nil {
				zipSum, err = r.Pacote.Fechar()
			} else {
				r.Pacote.Abandonar()
			}
			if err == nil {
				// a pasta só tinha o que já está no pacote
				if rmErr := os.RemoveAll(dir); rmErr != nil {
					fmt.Fprintln(os.Stderr, "aviso: a pasta de apoio da coleta não foi apagada:", rmErr)
				}
			}
		} else {
			zipPath, zipSum, err = evidence.Zip(dir)
		}
		if err != nil {
			return fmt.Errorf("empacotando: %w", err)
		}
		fmt.Fprintf(console, "pacote: %s\nsha256 do pacote: %s\nRegistre este hash no formulário de cadeia de custódia.\n", zipPath, zipSum)
		alvo = zipPath
		if priv != nil {
			if err := sign(zipPath, priv, *examiner, *tsa); err != nil {
				fmt.Fprintln(os.Stderr, "aviso: assinatura não concluída:", err)
			}
		}
		if certAnalise != nil {
			if err := signICP(zipPath, certAnalise, *tsa); err != nil {
				fmt.Fprintln(os.Stderr, "aviso: assinatura com certificado não concluída:", err)
			}
		}
	}
	if *analisar {
		// A análise é gravada ao lado do pacote, nunca dentro dele.
		saida := strings.TrimSuffix(strings.TrimRight(dir, `/\`), filepath.Ext(dir)) + "_analise"
		opAnalise := analysis.Opcoes{Base: *base, Regras: *regras}
		falsoPos.aplicar(&opAnalise)
		res, err := runAnalysis(alvo, saida, opAnalise)
		if err != nil {
			fmt.Fprintln(os.Stderr, "aviso: análise não concluída:", err)
		} else if chavesAmostras != nil {
			if _, err := coletarAmostras(res, r.Env, dir, alvo, chavesAmostras, console); err != nil {
				fmt.Fprintln(os.Stderr, "aviso: pacote de amostras não concluído:", err)
			}
		}
		if destinatarios != nil {
			fmt.Fprintln(console, "AVISO: o relatório de análise fica em claro em", saida)
		}
	}
	if destinatarios != nil {
		cifrado, soma, err := cifrarPacote(alvo, destinatarios)
		if err != nil {
			return fmt.Errorf("cifrando o pacote (as cópias em claro foram mantidas em %s): %w", filepath.Dir(alvo), err)
		}
		// Só depois de o pacote cifrado estar gravado e conferido as cópias em claro saem.
		if err := os.Remove(alvo); err != nil {
			return fmt.Errorf("apagando o pacote em claro: %w", err)
		}
		if err := os.RemoveAll(dir); err != nil {
			return fmt.Errorf("apagando a pasta da coleta em claro: %w", err)
		}
		fmt.Fprintf(console, "pacote cifrado: %s\nsha256 do pacote cifrado: %s\nPara abrir: pentefino decifrar -chave <chave privada> %s\n", cifrado, soma, filepath.Base(cifrado))
		alvo = cifrado
	}
	if *enviar != "" {
		if err := enviarPacote(ctx, console, *enviar, alvo, envio.Opcoes{PermitirHTTP: *enviarHTTP}); err != nil {
			return fmt.Errorf("%w\nO pacote continua em %s; repita com: pentefino enviar <destino> %s", err, filepath.Dir(alvo), filepath.Base(alvo))
		}
	}
	return nil
}

// enviarPacote manda o pacote e os arquivos que o acompanham e grava o recibo.
func enviarPacote(ctx context.Context, console io.Writer, destino, pacote string, o envio.Opcoes) error {
	arqs := envio.ArquivosDoPacote(pacote)
	if envio.EhURL(destino) && !strings.Contains(destino, envio.Marcador) && len(arqs) > 1 {
		fmt.Fprintf(console, "aviso: a URL vale para um arquivo; só %s será enviado. Hash, assinatura e carimbo ficam ao lado do pacote (use %s na URL para mandar tudo)\n",
			filepath.Base(pacote), envio.Marcador)
		arqs = arqs[:1]
	}
	o.Log = func(f string, a ...any) { fmt.Fprintf(console, f+"\n", a...) }
	fmt.Fprintf(console, "enviando %d arquivo(s) para %s\n", len(arqs), envio.SemSegredo(destino))
	recibos, err := envio.Enviar(ctx, destino, arqs, o)
	if len(recibos) > 0 {
		if nome, e := envio.GravarRecibo(pacote, recibos); e == nil {
			fmt.Fprintln(console, "recibo do envio:", nome)
		}
	}
	return err
}

// cmdEnviar manda um pacote já coletado.
func cmdEnviar(args []string) error {
	fs := flag.NewFlagSet("enviar", flag.ExitOnError)
	permitirHTTP := fs.Bool("http", false, "aceita destino http://, sem TLS (só para laboratório)")
	tentativas := fs.Int("tentativas", 8, "tentativas por arquivo, com espera crescente entre elas")
	var pos []string
	for len(args) > 0 {
		_ = fs.Parse(args)
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(pos) != 2 {
		return fmt.Errorf("uso: pentefino enviar [-tentativas N] <URL pré-assinada ou pasta de rede> <pacote.zip ou pacote.zip.age>")
	}
	if info, err := os.Stat(pos[1]); err != nil || info.IsDir() {
		return fmt.Errorf("%s não é um pacote (.zip ou .zip.age); uso: pentefino enviar <destino> <pacote>", envio.SemSegredo(pos[1]))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return enviarPacote(ctx, os.Stdout, pos[0], pos[1], envio.Opcoes{PermitirHTTP: *permitirHTTP, Tentativas: *tentativas})
}

// cifrarPacote cifra o .zip para as chaves públicas da equipe, grava o
// .sha256 do arquivo cifrado e confere a gravação relendo o arquivo.
func cifrarPacote(zipPath string, rs []age.Recipient) (string, string, error) {
	destino := zipPath + cifra.Extensao
	soma, err := cifra.Cifrar(zipPath, destino, rs)
	if err != nil {
		return "", "", err
	}
	relido, _, err := evidence.HashFile(destino)
	if err != nil || relido != soma {
		os.Remove(destino)
		return "", "", fmt.Errorf("o pacote cifrado não foi gravado corretamente")
	}
	if err := os.WriteFile(destino+".sha256", []byte(soma+"  "+filepath.Base(destino)+"\n"), 0o640); err != nil {
		return "", "", err
	}
	return destino, soma, nil
}

// cmdDecifrar abre um pacote cifrado com a chave privada da equipe.
func cmdDecifrar(args []string) error {
	fs := flag.NewFlagSet("decifrar", flag.ExitOnError)
	chave := fs.String("chave", "", "chave privada de cifragem (pentefino chaves -cifragem) (obrigatório)")
	saida := fs.String("saida", "", "pasta onde gravar o pacote decifrado (padrão: a do pacote cifrado)")
	var pos []string
	for len(args) > 0 {
		_ = fs.Parse(args)
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if *chave == "" || len(pos) != 1 {
		return fmt.Errorf("uso: pentefino decifrar -chave %s [-saida pasta] <pacote.zip.age>", cifra.ArquivoPrivada)
	}
	origem := pos[0]
	if !cifra.Cifrado(origem) {
		return fmt.Errorf("%s não é um pacote cifrado pelo triagem (formato age)", origem)
	}
	ids, err := cifra.Identidades(*chave)
	if err != nil {
		return err
	}
	if b, err := os.ReadFile(origem + ".sha256"); err == nil {
		got, _, err := evidence.HashFile(origem)
		if err != nil {
			return err
		}
		if want := strings.Fields(string(b)); len(want) > 0 && want[0] != got {
			return fmt.Errorf("o pacote cifrado NÃO confere com %s: foi alterado ou a transferência falhou", filepath.Base(origem)+".sha256")
		}
		fmt.Println("pacote cifrado: hash confere com", filepath.Base(origem)+".sha256")
	}
	nome := strings.TrimSuffix(filepath.Base(origem), cifra.Extensao)
	if nome == filepath.Base(origem) {
		nome += ".decifrado"
	}
	pasta := filepath.Dir(origem)
	if *saida != "" {
		pasta = *saida
		if err := os.MkdirAll(pasta, 0o750); err != nil {
			return err
		}
	}
	destino := filepath.Join(pasta, nome)
	soma, err := cifra.Decifrar(origem, destino, ids)
	if err != nil {
		return err
	}
	fmt.Printf("pacote decifrado: %s\nsha256: %s\n", destino, soma)
	// O .sha256, a assinatura e o carimbo do pacote original acompanham o cifrado.
	base := strings.TrimSuffix(origem, cifra.Extensao)
	for _, ext := range []string{".sha256", ".sig", ".tsr", ".p7s"} {
		b, err := os.ReadFile(base + ext)
		if err != nil {
			continue
		}
		if ext == ".sha256" {
			if want := strings.Fields(string(b)); len(want) > 0 && want[0] != soma {
				return fmt.Errorf("o pacote decifrado NÃO confere com o hash registrado na coleta (%s)", filepath.Base(base)+ext)
			}
			fmt.Println("confere com o hash registrado na coleta (" + filepath.Base(base) + ext + ")")
		}
		if pasta != filepath.Dir(origem) {
			_ = os.WriteFile(destino+ext, b, 0o640)
		}
	}
	fmt.Printf("Agora confira o conteúdo: pentefino verificar %s\n", destino)
	return nil
}

// ramArtifact monta o artefato de captura de memória com a ferramenta externa indicada.
func ramArtifact(ferramenta string) (collector.Artifact, error) {
	if ferramenta == "auto" {
		exe, _ := os.Executable()
		dir := filepath.Dir(exe)
		var achados []string
		for _, p := range []string{"avml*", "go-winpmem*", "winpmem*"} {
			m, _ := filepath.Glob(filepath.Join(dir, p))
			achados = append(achados, m...)
		}
		if len(achados) == 0 {
			return collector.Artifact{}, fmt.Errorf("-memoria auto: nenhum avml ou winpmem encontrado em %s", dir)
		}
		ferramenta = achados[0]
	}
	abs, err := filepath.Abs(ferramenta)
	if err != nil {
		return collector.Artifact{}, err
	}
	if _, err := os.Stat(abs); err != nil {
		return collector.Artifact{}, fmt.Errorf("ferramenta de memória não encontrada: %s", abs)
	}
	sum, _, _ := evidence.HashFile(abs)
	nome := strings.ToLower(filepath.Base(abs))
	args, ext := []string{abs, "{OUT}"}, "raw"
	switch {
	case strings.HasPrefix(nome, "avml"):
		ext = "lime"
		if avmlComSubcomandos(abs) {
			args = []string{abs, "acquire", "{OUT}"}
		}
	case strings.HasPrefix(nome, "go-winpmem"):
		args = []string{abs, "acquire", "{OUT}"}
	}
	return collector.Artifact{
		ID: "memoria.ram", Category: "memoria", Order: collector.OrdemRAM, NeedsAdmin: true, Timeout: 3 * time.Hour,
		Description: fmt.Sprintf("Captura da memória RAM com %s (sha256 %s)", filepath.Base(abs), sum),
		Export:      args, Output: "memoria/ram." + ext,
	}, nil
}

// apoioDaMemoria são os dois arquivos que deixam a análise ler a imagem de
// memória do Linux sem pacote de símbolos: os tipos do kernel (BTF) e os
// endereços dos símbolos (kallsyms), que mudam a cada inicialização. São
// copiados logo depois da captura, antes de qualquer outra coisa.
func apoioDaMemoria() []collector.Artifact {
	if runtime.GOOS != "linux" {
		return nil
	}
	return []collector.Artifact{
		{ID: "memoria.btf", Category: "memoria", Order: collector.OrdemRAM, Timeout: time.Minute,
			Description: "Tipos do kernel (BTF), para a análise da imagem de memória", Cmd: []string{"cat", "/sys/kernel/btf/vmlinux"}, Output: "memoria/btf_vmlinux"},
		{ID: "memoria.kallsyms", Category: "memoria", Order: collector.OrdemRAM, NeedsAdmin: true, Timeout: time.Minute,
			Description: "Endereços dos símbolos do kernel (kallsyms), para a análise da imagem de memória", Cmd: []string{"cat", "/proc/kallsyms"}, Output: "memoria/kallsyms.txt"},
	}
}

func cmdAnalyze(args []string) error {
	fs := flag.NewFlagSet("analisar", flag.ExitOnError)
	base := fs.String("base", "", "coleta de linha de base (máquina saudável) para comparação")
	ioc := fs.String("ioc", "", "arquivo com indicadores (hashes, IPs, domínios), um por linha")
	yara := fs.String("yara", "", "arquivo de regras YARA (requer o binário yara instalado)")
	sigmaDir := fs.String("sigma", "", "pasta com regras Sigma adicionais (.yml), somadas às 2 mil embutidas do SigmaHQ")
	semSigma := fs.Bool("sem-sigma", false, "não aplicar regras Sigma aos logs EVTX")
	regras := fs.String("regras", "", "pasta com regras de achado da equipe (*.yaml); formato em docs/REGRAS.md")
	simbolos := fs.String("simbolos", "", "pasta com símbolos do kernel do Windows gerados por \"pentefino simbolos\", para ler a imagem de memória")
	falsoPos := registrarFalsoPositivo(fs, true)
	saida := fs.String("saida", "", "pasta do relatório (padrão: <coleta>_analise ao lado da coleta)")
	certificado := fs.String("certificado", "", "certificado digital A1 (.pfx ou .p12, ICP-Brasil): o relatorio_tecnico.pdf sai assinado; a senha vem da variável de ambiente "+variavelSenhaCert)
	tsaPDF := fs.String("tsa", "", "com -certificado: URL de carimbo do tempo RFC 3161 embutido na assinatura do PDF (\"padrao\" = "+tsaPadrao+")")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "uso: pentefino analisar [opções] <coleta.zip ou pasta>")
		fs.PrintDefaults()
	}
	// aceita opções antes ou depois do caminho
	var pos []string
	for len(args) > 0 {
		_ = fs.Parse(args)
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(pos) != 1 {
		fs.Usage()
		return fmt.Errorf("informe uma coleta")
	}
	out := *saida
	if out == "" {
		out = strings.TrimSuffix(strings.TrimRight(pos[0], `/\`), ".zip") + "_analise"
	}
	op := analysis.Opcoes{Base: *base, IOC: *ioc, YARA: *yara, Sigma: *sigmaDir, SemSigma: *semSigma, Regras: *regras, Simbolos: *simbolos}
	falsoPos.aplicar(&op)
	if *certificado != "" {
		var err error
		if certAnalise, err = lerCertificadoICP(*certificado); err != nil {
			return err
		}
		tsaAnalise = *tsaPDF
	}
	_, err := runAnalysis(pos[0], out, op)
	return err
}

func sign(pacote string, priv ed25519.PrivateKey, responsavel, tsa string) error {
	if tsa == "padrao" || tsa == "padrão" {
		tsa = tsaPadrao
	}
	a, err := assinatura.Assinar(pacote, priv, responsavel, tsa)
	if err != nil {
		return err
	}
	fmt.Printf("assinatura: %s.sig (Ed25519, chave %s)\n", pacote, a.ImpressaoChave)
	if !a.CarimboHorario.IsZero() {
		fmt.Printf("carimbo do tempo: %s UTC por %s (%s.tsr)\n", a.CarimboHorario.Format(time.RFC3339), a.CarimboTSA, pacote)
	}
	return nil
}

func cmdKeys(args []string) error {
	fs := flag.NewFlagSet("chaves", flag.ExitOnError)
	dir := fs.String("saida", ".", "pasta onde gravar o par de chaves")
	cifragem := fs.Bool("cifragem", false, "gera o par de chaves de cifragem do pacote (para coletar -cifrar e decifrar), em vez do par de assinatura")
	_ = fs.Parse(args)
	if *cifragem {
		priv, pub, err := cifra.GerarChaves(*dir)
		if err != nil {
			return err
		}
		rs, textos, _ := cifra.Destinatarios(pub)
		if len(rs) != 1 {
			return fmt.Errorf("chave pública gerada não pôde ser relida")
		}
		fmt.Printf("chave privada de cifragem: %s  (fica só com a equipe; sem ela o pacote não abre)\n", priv)
		fmt.Printf("chave pública de cifragem: %s\n  %s\n  (vai com o coletor: pentefino coletar -cifrar %s ...)\n", pub, textos[0], filepath.Base(pub))
		return nil
	}
	priv, pub, err := assinatura.GerarChaves(*dir)
	if err != nil {
		return err
	}
	k, _ := assinatura.LerPublica(pub)
	fmt.Printf("chave privada: %s  (guarde com segurança; não leve para o equipamento investigado se puder assinar depois)\n", priv)
	fmt.Printf("chave pública: %s\nimpressão digital: %s  (publique para quem for verificar)\n", pub, assinatura.ImpressaoDigital(k))
	return nil
}

func cmdSign(args []string) error {
	fs := flag.NewFlagSet("assinar", flag.ExitOnError)
	chave := fs.String("chave", "", "chave privada gerada por \"pentefino chaves\"")
	certificado := fs.String("certificado", "", descCertificado+"; num PDF, a assinatura vai dentro do arquivo")
	tsa := fs.String("tsa", "", "URL de carimbo do tempo RFC 3161 (\"padrao\" = "+tsaPadrao+")")
	resp := fs.String("responsavel", "", "nome de quem assina")
	var pos []string
	for len(args) > 0 {
		_ = fs.Parse(args)
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if (*chave == "" && *certificado == "") || len(pos) != 1 {
		return fmt.Errorf("uso: pentefino assinar -chave pentefino_chave_privada.pem [-certificado titular.pfx] [-tsa padrao] <pacote.zip ou relatorio.pdf>")
	}
	ehPDF := strings.HasSuffix(strings.ToLower(pos[0]), ".pdf")
	var cert *assinatura.Certificado
	if *certificado != "" {
		var err error
		if cert, err = lerCertificadoICP(*certificado); err != nil {
			return err
		}
	}
	if ehPDF {
		if cert == nil {
			return fmt.Errorf("para assinar um PDF por dentro, informe -certificado; com -chave, a assinatura de um PDF fica num arquivo .sig ao lado: renomeie ou assine o pacote")
		}
		return signPDF(pos[0], strings.TrimSuffix(pos[0], filepath.Ext(pos[0]))+"_assinado.pdf", cert, *tsa)
	}
	if *chave != "" {
		priv, err := assinatura.LerPrivada(*chave)
		if err != nil {
			return err
		}
		if err := sign(pos[0], priv, *resp, *tsa); err != nil {
			return err
		}
	}
	if cert != nil {
		return signICP(pos[0], cert, *tsa)
	}
	return nil
}

func runAnalysis(alvo, saida string, op analysis.Opcoes) (*analysis.Resultado, error) {
	r, err := analysis.Analisar(alvo, op, version)
	if err != nil {
		return nil, err
	}
	arqs, err := r.Gravar(saida, alvo)
	if err != nil {
		return nil, err
	}
	assinarRelatorioTecnico(saida)
	fmt.Printf("\nANÁLISE: %s\n", r.Veredito)
	fmt.Printf("achados: %d crítica, %d alta, %d média, %d baixa, %d info",
		r.Contagem["crítica"], r.Contagem["alta"], r.Contagem["média"], r.Contagem["baixa"], r.Contagem["info"])
	if len(r.Mudancas) > 0 {
		fmt.Printf(" | %d mudanças desde a linha de base", len(r.Mudancas))
	}
	fmt.Println()
	for _, a := range r.Achados {
		if a.Severidade >= analysis.Alta {
			fmt.Printf("  [%s] %s\n", a.Severidade, a.Titulo)
		}
	}
	fmt.Println("relatório:", arqs[0])
	for _, f := range arqs {
		if strings.HasSuffix(f, ".pdf") {
			fmt.Println("relatório técnico (PDF, para anexar a laudo ou registro do incidente):", f)
		}
	}
	return r, nil
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verificar", flag.ExitOnError)
	pubKey := fs.String("chave-publica", "", "chave pública da equipe para confirmar quem assinou")
	raizes := fs.String("raizes", "", "autoridades raiz a mais para conferir assinatura feita com certificado digital: arquivo PEM ou pasta com .pem, .crt ou .cer")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("uso: pentefino verificar <pasta, arquivo .zip ou PDF assinado>")
	}
	target := fs.Arg(0)
	if info, err := os.Stat(target); err == nil && !info.IsDir() && strings.HasSuffix(strings.ToLower(target), ".pdf") {
		if _, err := os.Stat(target + ".sig"); err != nil {
			return verificarPDF(target, *raizes)
		}
	}
	if info, err := os.Stat(target); err == nil && !info.IsDir() && cifra.Cifrado(target) {
		if b, err := os.ReadFile(target + ".sha256"); err == nil {
			got, _, err := evidence.HashFile(target)
			if err != nil {
				return err
			}
			if want := strings.Fields(string(b)); len(want) > 0 && want[0] == got {
				fmt.Println("pacote cifrado: hash confere com", filepath.Base(target)+".sha256")
			} else {
				fmt.Println("pacote cifrado: HASH DIVERGENTE de", filepath.Base(target)+".sha256")
			}
		}
		return fmt.Errorf("o pacote está cifrado: abra com \"pentefino decifrar -chave <chave privada> %s\" e verifique o .zip resultante", filepath.Base(target))
	}
	if strings.HasSuffix(strings.ToLower(target), ".zip") {
		if b, err := os.ReadFile(target + ".sha256"); err == nil {
			want := strings.Fields(string(b))
			got, _, err := evidence.HashFile(target)
			if err != nil {
				return err
			}
			if len(want) > 0 && want[0] == got {
				fmt.Println("pacote: hash confere com", filepath.Base(target)+".sha256")
			} else {
				fmt.Println("pacote: HASH DIVERGENTE de", filepath.Base(target)+".sha256")
			}
		}
	}
	sigFalhou := false
	if _, err := os.Stat(target + ".sig"); err == nil {
		var pub ed25519.PublicKey
		if *pubKey != "" {
			if pub, err = assinatura.LerPublica(*pubKey); err != nil {
				return err
			}
		}
		rv, err := assinatura.Verificar(target, pub)
		switch {
		case err != nil:
			fmt.Println("assinatura: ERRO", err)
			sigFalhou = true
		case !rv.AssinaturaOK:
			fmt.Println("assinatura: INVÁLIDA (pacote alterado ou assinatura de outra chave)")
			sigFalhou = true
		case pub != nil && rv.ChaveConfiavel:
			fmt.Printf("assinatura: válida, feita pela chave informada (%s) em %s\n", rv.Assinatura.ImpressaoChave, rv.Assinatura.AssinadoEm.Format(time.RFC3339))
		case pub != nil:
			fmt.Println("assinatura: feita por OUTRA chave, diferente da informada")
			sigFalhou = true
		default:
			fmt.Printf("assinatura: válida, chave %s. Confira se esta impressão digital é a da sua equipe (ou use -chave-publica)\n", rv.Assinatura.ImpressaoChave)
		}
		if rv != nil && rv.Carimbo != nil {
			fmt.Printf("carimbo do tempo: o pacote existia em %s UTC (TSA %s, série %s)\n", rv.Carimbo.Horario.Format(time.RFC3339), rv.Assinatura.CarimboTSA, rv.Carimbo.Serial)
		} else if rv != nil && rv.ErroCarimbo != "" {
			fmt.Println("carimbo do tempo: INVÁLIDO:", rv.ErroCarimbo)
			sigFalhou = true
		}
	}
	if _, err := os.Stat(target + assinatura.ArquivoICP); err == nil {
		pool, _, err := assinatura.Raizes(*raizes)
		if err != nil {
			return fmt.Errorf("-raizes: %w", err)
		}
		r, err := assinatura.VerificarPacoteICP(target, pool)
		if relatarICP("assinatura com certificado digital", r, err) {
			sigFalhou = true
		}
	}
	// Arquivo avulso assinado com "pentefino assinar" (por exemplo, o SHA256SUMS de
	// uma release): não há manifesto para conferir, só a assinatura.
	if info, err := os.Stat(target); err == nil && !info.IsDir() && !strings.HasSuffix(strings.ToLower(target), ".zip") {
		_, errSig := os.Stat(target + ".sig")
		_, errICP := os.Stat(target + assinatura.ArquivoICP)
		if errSig == nil || errICP == nil {
			if sigFalhou {
				return fmt.Errorf("a verificação da assinatura falhou")
			}
			fmt.Println("RESULTADO: assinatura confere (arquivo avulso, sem manifesto de coleta)")
			return nil
		}
	}
	res, err := evidence.Verify(target)
	if err != nil {
		return err
	}

	m := res.Manifest
	fmt.Printf("caso %s | host %s | coleta %s | %d arquivos conferidos\n",
		m.CaseID, m.Hostname, m.Started.Format(time.RFC3339), res.Checked)
	if res.OK() {
		fmt.Println("RESULTADO: íntegro, todos os hashes conferem")
		if sigFalhou {
			return fmt.Errorf("a verificação da assinatura falhou")
		}
		return nil
	}
	for _, p := range res.Problems {
		fmt.Printf("  %-60s %s\n", p.File, p.Reason)
	}
	return fmt.Errorf("RESULTADO: %d divergência(s) encontrada(s)", len(res.Problems))
}

func cmdList(args []string) error {
	fs := flag.NewFlagSet("listar", flag.ExitOnError)
	goos := fs.String("so", runtime.GOOS, "windows | linux")
	profile := fs.String("perfil", "completo", "rapido | completo | perfil por cenário")
	md := fs.Bool("markdown", false, "saída em tabela Markdown")
	defs := fs.String("definicoes", "", "pasta com definições de artefatos da equipe (*.yaml), somadas às embutidas")
	_ = fs.Parse(args)
	prof, cenario, err := resolverPerfil(*profile, *defs)
	if err != nil {
		return err
	}
	arts, _, err := collector.Carregar(*goos, *defs)
	if err != nil {
		return err
	}
	if *md {
		fmt.Println("| Fase | Artefato | Descrição | Perfil | Admin |")
		fmt.Println("|---|---|---|---|---|")
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	for _, a := range arts {
		if (cenario == nil && a.Profile > prof) || (cenario != nil && !cenario.Seleciona(a)) {
			continue
		}
		admin := ""
		if a.NeedsAdmin {
			admin = "sim"
		}
		if *md {
			fmt.Printf("| %s | `%s` | %s | %s | %s |\n", collector.PhaseName(a.Order), a.ID, a.Description, a.Profile, admin)
		} else {
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n", a.Order, a.ID, a.Profile, admin, a.Description)
		}
	}
	return tw.Flush()
}

var unsafeChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func safe(s string) string {
	s = unsafeChars.ReplaceAllString(s, "-")
	if s == "" {
		return "desconhecido"
	}
	return s
}

func isPrivileged() bool {
	if runtime.GOOS == "windows" {
		// Abrir o disco físico só é permitido a administradores com token elevado.
		f, err := os.Open(`\\.\PHYSICALDRIVE0`)
		if err != nil {
			return false
		}
		f.Close()
		return true
	}
	return os.Geteuid() == 0
}

// utcLogger prefixa cada linha com o horário UTC.
type utcLogger struct{ l *log.Logger }

func (u *utcLogger) Printf(format string, args ...any) {
	u.l.Printf("%s %s", time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), fmt.Sprintf(format, args...))
}

// cmdPerfis lista os perfis por cenário: a que perguntas cada um responde e
// quantos artefatos coleta em cada sistema.
func cmdPerfis(args []string) error {
	fs := flag.NewFlagSet("perfis", flag.ExitOnError)
	md := fs.Bool("markdown", false, "saída em Markdown (gera docs/PERFIS.md)")
	defs := fs.String("definicoes", "", "pasta com definições da equipe (*.yaml), somadas às embutidas")
	cenarios := fs.String("cenarios", "", "imprime só os cenários do laboratório que o perfil indicado precisa revelar (com -so)")
	goos := fs.String("so", runtime.GOOS, "windows | linux, para -cenarios")
	_ = fs.Parse(args)
	perfis, err := collector.CarregarPerfis(*defs)
	if err != nil {
		return err
	}
	if *cenarios != "" {
		p, ok := collector.AcharPerfil(perfis, *cenarios)
		if !ok {
			return fmt.Errorf("perfil %q não existe", *cenarios)
		}
		fmt.Println(strings.Join(p.Cenarios[*goos], ","))
		return nil
	}
	artefatos := map[string][]collector.Artifact{}
	for _, so := range []string{"windows", "linux"} {
		if artefatos[so], _, err = collector.Carregar(so, *defs); err != nil {
			return err
		}
	}
	for _, p := range perfis {
		conta := map[string]int{}
		ids := map[string][]string{}
		for so, arts := range artefatos {
			for _, a := range arts {
				if p.Seleciona(a) {
					conta[so]++
					ids[so] = append(ids[so], "`"+a.ID+"`")
				}
			}
		}
		if *md {
			fmt.Printf("## `%s`\n\n%s.\n\n**Perguntas que responde**\n\n", p.ID, p.Descricao)
			for _, q := range p.Perguntas {
				fmt.Printf("- %s\n", q)
			}
			fmt.Printf("\n| Sistema | Artefatos | Cenários do laboratório |\n|---|---|---|\n")
			for _, so := range []string{"windows", "linux"} {
				fmt.Printf("| %s | %d | %s |\n", so, conta[so], strings.Join(p.Cenarios[so], ", "))
			}
			for _, so := range []string{"windows", "linux"} {
				fmt.Printf("\n<details><summary>Artefatos no %s</summary>\n\n%s\n\n</details>\n", so, strings.Join(ids[so], ", "))
			}
			fmt.Println()
			continue
		}
		fmt.Printf("%s\n  %s\n  artefatos: %d no Windows, %d no Linux\n", p.ID, p.Descricao, conta["windows"], conta["linux"])
		for _, q := range p.Perguntas {
			fmt.Printf("  - %s\n", q)
		}
		fmt.Println()
	}
	if !*md {
		fmt.Println("Use: pentefino coletar -perfil <id> ...   |   pentefino listar -perfil <id> -so windows")
	}
	return nil
}

func cmdDefinicoes(args []string) error {
	fs := flag.NewFlagSet("definicoes", flag.ExitOnError)
	exportar := fs.String("exportar", "", "copia as definições embutidas para esta pasta, como ponto de partida")
	validar := fs.String("validar", "", "valida uma pasta de definições da equipe contra as embutidas, para Linux e Windows")
	_ = fs.Parse(args)
	switch {
	case *exportar != "":
		n, err := collector.ExportarDefinicoes(*exportar)
		if err != nil {
			return err
		}
		fmt.Printf("%d arquivo(s) exportado(s) para %s\n", n, *exportar)
		fmt.Println("Edite cópias com nomes próprios e use: pentefino coletar -definicoes <pasta> ...")
		return nil
	case *validar != "":
		for _, goos := range []string{"linux", "windows"} {
			arts, fontes, err := collector.Carregar(goos, *validar)
			if err != nil {
				return fmt.Errorf("%s: %w", goos, err)
			}
			if _, err := collector.CarregarPerfis(*validar); err != nil {
				return err
			}
			ext := 0
			for _, f := range fontes {
				if f.Externa {
					ext++
				}
			}
			fmt.Printf("%-8s ok: %d artefatos (%d arquivo(s) externo(s))\n", goos, len(arts), ext)
		}
		return nil
	}
	fs.Usage()
	return fmt.Errorf("informe -exportar ou -validar")
}

// avmlComSubcomandos diz se o AVML é de uma versão com subcomandos
// ("avml acquire <arquivo>"); as antigas recebem o arquivo direto ("avml <arquivo>").
func avmlComSubcomandos(bin string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, bin, "--help").CombinedOutput()
	return avmlAjudaTemAcquire(string(out))
}

func avmlAjudaTemAcquire(ajuda string) bool {
	for _, l := range strings.Split(ajuda, "\n") {
		if f := strings.Fields(l); len(f) > 0 && f[0] == "acquire" {
			return true
		}
	}
	return false
}

// cmdRegras valida uma pasta de regras de achado da equipe e, com -testar,
// mostra o que elas achariam numa coleta, sem gerar relatório.
func cmdRegras(args []string) error {
	fs := flag.NewFlagSet("regras", flag.ExitOnError)
	validar := fs.String("validar", "", "pasta com as regras da equipe (*.yaml)")
	testar := fs.String("testar", "", "coleta (.zip ou pasta) em que aplicar as regras")
	_ = fs.Parse(args)
	if *validar == "" {
		fs.Usage()
		return fmt.Errorf("informe -validar <pasta>")
	}
	regras, err := analysis.CarregarRegrasEquipe(*validar)
	if err != nil {
		return err
	}
	fmt.Printf("%d regra(s) válida(s) em %s\n", len(regras), *validar)
	if *testar == "" {
		for _, r := range regras {
			fmt.Printf("  %-40s %-8s %s\n", r.ID, r.Severidade, r.Titulo)
		}
		return nil
	}
	c, err := analysis.Abrir(*testar)
	if err != nil {
		return err
	}
	defer c.Fechar()
	achados := analysis.AplicarRegrasEquipe(c, regras)
	fmt.Printf("%d regra(s) dispararam em %s\n", len(achados), *testar)
	for _, a := range achados {
		fmt.Printf("\n[%s] %s  (%s)\n", a.Severidade, a.Titulo, a.Regra)
		for _, e := range a.Evidencias {
			fmt.Printf("    %s: %s\n", e.Arquivo, e.Trecho)
		}
	}
	return nil
}
