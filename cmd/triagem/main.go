// Comando triagem: coletor de triagem forense para endpoints Windows e Linux.
//
// Uso:
//
//	triagem coletar -caso INC-2027-001 -responsavel "Nome" -saida E:\coletas
//	triagem verificar E:\coletas\HOST_20270115T120000Z.zip
//	triagem listar [-so windows|linux] [-perfil completo]
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/DanielDz21/triagem-forense/internal/collector"
	"github.com/DanielDz21/triagem-forense/internal/evidence"
)

const toolName = "triagem-forense"

// version é definido na compilação: -ldflags "-X main.version=v0.1.0"
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "coletar":
		err = cmdCollect(os.Args[2:])
	case "verificar":
		err = cmdVerify(os.Args[2:])
	case "listar":
		err = cmdList(os.Args[2:])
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
  coletar     executa a coleta no equipamento atual
  verificar   confere a integridade de uma coleta (pasta ou .zip)
  listar      mostra os artefatos coletados por sistema e perfil
  versao      mostra a versão

Use "triagem <comando> -h" para ver as opções de cada comando.
`, toolName, version)
}

func parseProfile(s string) (collector.Profile, error) {
	switch strings.ToLower(s) {
	case "rapido", "rápido":
		return collector.Rapido, nil
	case "completo":
		return collector.Completo, nil
	}
	return 0, fmt.Errorf("perfil inválido %q (use rapido ou completo)", s)
}

func cmdCollect(args []string) error {
	fs := flag.NewFlagSet("coletar", flag.ExitOnError)
	caseID := fs.String("caso", "", "identificador do caso/incidente (obrigatório)")
	examiner := fs.String("responsavel", "", "nome de quem executa a coleta (obrigatório)")
	out := fs.String("saida", ".", "pasta de destino; prefira mídia externa ou compartilhamento de rede")
	profile := fs.String("perfil", "rapido", "rapido | completo")
	notes := fs.String("obs", "", "observações para a cadeia de custódia")
	maxMB := fs.Int64("max-arquivo", 512, "tamanho máximo, em MB, de cada arquivo copiado ou com hash calculado")
	timeout := fs.Duration("timeout", 2*time.Minute, "tempo limite padrão por artefato")
	noZip := fs.Bool("sem-zip", false, "não empacotar a coleta em .zip")
	_ = fs.Parse(args)

	if strings.TrimSpace(*caseID) == "" || strings.TrimSpace(*examiner) == "" {
		return fmt.Errorf("-caso e -responsavel são obrigatórios (registro de cadeia de custódia)")
	}
	prof, err := parseProfile(*profile)
	if err != nil {
		return err
	}
	arts := collector.ForOS(runtime.GOOS)
	if len(arts) == 0 {
		return fmt.Errorf("sistema %s não suportado", runtime.GOOS)
	}

	start := time.Now().UTC()
	host, _ := os.Hostname()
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
	logger := log.New(io.MultiWriter(os.Stdout, logFile), "", 0)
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
		Hostname: host, OS: runtime.GOOS, Arch: runtime.GOARCH,
		RunAsUser: runAs, Privileged: isPrivileged(), Profile: prof.String(),
		LocalTZ: zone, Started: start,
	}

	lg.Printf("%s %s | caso %s | responsável %s", toolName, version, *caseID, *examiner)
	lg.Printf("host %s (%s/%s) | perfil %s | privilegiado: %v", host, runtime.GOOS, runtime.GOARCH, prof, m.Privileged)
	lg.Printf("sha256 da ferramenta: %s", toolSum)
	lg.Printf("destino: %s", dir)
	if !m.Privileged {
		lg.Printf("AVISO: sem privilégio administrativo; artefatos que exigem privilégio serão ignorados")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	r := &collector.Runner{
		Dir: dir, Manifest: m, Log: lg, DefaultTimeout: *timeout,
		Env: collector.Env{OS: runtime.GOOS, Profile: prof, Privileged: m.Privileged, MaxFileSize: *maxMB << 20, OutDir: dir},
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

	if *noZip {
		return nil
	}
	logFile.Close() // o log entra no pacote; mensagens seguintes vão só ao console
	zipPath, zipSum, err := evidence.Zip(dir)
	if err != nil {
		return fmt.Errorf("empacotando: %w", err)
	}
	fmt.Printf("pacote: %s\nsha256 do pacote: %s\nRegistre este hash no formulário de cadeia de custódia.\n", zipPath, zipSum)
	return nil
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verificar", flag.ExitOnError)
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("uso: triagem verificar <pasta ou arquivo .zip>")
	}
	target := fs.Arg(0)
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
	res, err := evidence.Verify(target)
	if err != nil {
		return err
	}
	m := res.Manifest
	fmt.Printf("caso %s | host %s | coleta %s | %d arquivos conferidos\n",
		m.CaseID, m.Hostname, m.Started.Format(time.RFC3339), res.Checked)
	if res.OK() {
		fmt.Println("RESULTADO: íntegro, todos os hashes conferem")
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
	profile := fs.String("perfil", "completo", "rapido | completo")
	md := fs.Bool("markdown", false, "saída em tabela Markdown")
	_ = fs.Parse(args)
	prof, err := parseProfile(*profile)
	if err != nil {
		return err
	}
	arts := collector.ForOS(*goos)
	if len(arts) == 0 {
		return fmt.Errorf("sistema %s não suportado", *goos)
	}
	if *md {
		fmt.Println("| Fase | Artefato | Descrição | Perfil | Admin |")
		fmt.Println("|---|---|---|---|---|")
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	for _, a := range arts {
		if a.Profile > prof {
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
