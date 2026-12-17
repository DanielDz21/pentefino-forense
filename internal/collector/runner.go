package collector

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

// Logger recebe mensagens de progresso (console e coleta.log).
type Logger interface {
	Printf(format string, args ...any)
}

// Runner executa os artefatos e registra cada resultado no manifesto.
type Runner struct {
	caixa    caixaDasPastas
	Dir      string // pasta da coleta
	Env      Env
	Manifest *evidence.Manifest
	Log      Logger
	// DefaultTimeout é usado quando o artefato não define o seu.
	DefaultTimeout time.Duration
	// MaxTotal limita, em bytes, o tamanho somado da coleta (0 = sem limite).
	// Atingido o limite, os artefatos seguintes são ignorados e o corte fica
	// registrado no manifesto.
	MaxTotal int64
	// AbrirVolume abre o volume NTFS em modo bruto (nil = volume do sistema no Windows).
	AbrirVolume AbridorVolume
	// Pacote, quando preenchido, recebe os artefatos direto no .zip: nada é
	// gravado na pasta da coleta, a não ser o arquivo que uma ferramenta
	// externa precisa escrever por conta própria, que vai para o pacote e é
	// apagado em seguida.
	Pacote *evidence.Empacotador

	gravados int64
}

// add registra a entrada no manifesto e contabiliza o volume gravado.
func (r *Runner) add(e evidence.Entry) {
	if e.File != "" {
		r.gravados += e.Size
	}
	r.Manifest.Add(e)
}

func (r *Runner) semEspaco(extra int64) bool {
	return r.MaxTotal > 0 && r.gravados+extra > r.MaxTotal
}

func (r *Runner) motivoLimite() string {
	return fmt.Sprintf("limite total da coleta atingido (%d MB)", r.MaxTotal>>20)
}

// Run coleta, em sequência e na ordem de volatilidade, todos os artefatos aplicáveis.
func (r *Runner) Run(ctx context.Context, arts []Artifact) {
	for i, a := range arts {
		if ctx.Err() != nil {
			r.Log.Printf("coleta interrompida: %v", ctx.Err())
			return
		}
		r.Log.Printf("[%d/%d] %s: %s", i+1, len(arts), a.ID, a.Description)
		switch {
		case r.Env.Cenario != nil && a.Order != OrdemRAM && !r.Env.Cenario.Seleciona(a):
			r.skip(a, "fora do perfil "+r.Env.Cenario.ID)
		case r.Env.Cenario == nil && a.Profile > r.Env.Profile:
			r.skip(a, "fora do perfil "+r.Env.Profile.String())
		case a.NeedsAdmin && !r.Env.Privileged:
			r.skip(a, "requer privilégio administrativo")
		case r.semEspaco(0):
			r.skip(a, r.motivoLimite())
		case r.Env.EmDisco() && r.coletarDoDisco(a):
			// tratado (ou ignorado, com o motivo) pela coleta de disco montado
		case len(a.Paths) > 0:
			r.copyPaths(a)
		case len(a.Shadow) > 0:
			r.copyShadow(ctx, a)
		case len(a.NTFS) > 0:
			r.copyNTFS(ctx, a)
		case a.Func != nil:
			r.runFunc(ctx, a)
		case len(a.Export) > 0:
			r.runExport(ctx, a)
		case len(a.Cmd) > 0:
			r.runCmd(ctx, a)
		}
	}
}

func (r *Runner) base(a Artifact) evidence.Entry {
	now := time.Now().UTC()
	return evidence.Entry{ArtifactID: a.ID, Category: a.Category, Order: a.Order, Started: now, Finished: now}
}

func (r *Runner) skip(a Artifact, why string) {
	e := r.base(a)
	e.Status = evidence.StatusIgnorado
	e.Error = why
	r.add(e)
	r.Log.Printf("    ignorado: %s", why)
}

func (r *Runner) timeout(a Artifact) time.Duration {
	if a.Timeout > 0 {
		return a.Timeout
	}
	if r.DefaultTimeout > 0 {
		return r.DefaultTimeout
	}
	return 2 * time.Minute
}

// caixaDasPastas guarda, para cada pasta já criada na coleta, a grafia com que
// ela foi criada. No Windows o disco não distingue maiúsculas: se um artefato
// grava em arquivos/C/WINDOWS (o Windows 11 devolve assim a pasta do sistema)
// e outro em arquivos/C/Windows, os dois caem na mesma pasta, mas o manifesto
// ficaria com duas grafias e a conferência num sistema que distingue (Linux)
// acusaria arquivo ausente. A primeira grafia vale para todos.
type caixaDasPastas struct {
	mu     sync.Mutex
	vistas map[string]string
}

func (c *caixaDasPastas) acertar(rel string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.vistas == nil {
		c.vistas = map[string]string{}
	}
	partes := strings.Split(rel, "/")
	chave, saida := "", ""
	for i, p := range partes {
		if i == len(partes)-1 { // o nome do arquivo fica como veio
			saida += p
			break
		}
		chave += strings.ToLower(p) + "/"
		if ja, ok := c.vistas[chave]; ok {
			p = ja
		} else {
			c.vistas[chave] = p
		}
		saida += p + "/"
	}
	return saida
}

// create abre o arquivo de saída garantindo que fica dentro da pasta da coleta.
func (r *Runner) create(rel string) (io.WriteCloser, string, error) {
	return r.createEm(rel, time.Time{})
}

// createEm é o create com a data de modificação da origem, usada quando o
// arquivo vai direto para o pacote (na pasta, quem acerta a data é o Chtimes).
func (r *Runner) createEm(rel string, modificado time.Time) (io.WriteCloser, string, error) {
	rel = filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
	if strings.HasPrefix(rel, "../") || rel == ".." || filepath.IsAbs(rel) {
		return nil, "", fmt.Errorf("caminho de saída inválido: %s", rel)
	}
	if runtime.GOOS == "windows" {
		rel = r.caixa.acertar(rel)
	}
	if r.Pacote != nil {
		if modificado.IsZero() {
			modificado = time.Now()
		}
		w, err := r.Pacote.Criar(rel, modificado)
		return w, rel, err
	}
	full := filepath.Join(r.Dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		return nil, "", err
	}
	f, err := os.OpenFile(full, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, "", err // sem isto, o *os.File nulo viraria uma interface não nula
	}
	return f, rel, nil
}

func (r *Runner) runCmd(ctx context.Context, a Artifact) {
	e := r.base(a)
	e.Source = describeCmd(a.Cmd)
	bin, err := resolveBinary(a.Cmd[0])
	if err != nil {
		e.Status = evidence.StatusIndisponivel
		e.Error = err.Error()
		e.Finished = time.Now().UTC()
		r.add(e)
		r.Log.Printf("    indisponível: %v", err)
		return
	}
	f, rel, err := r.create(a.Output)
	if err != nil {
		r.fail(e, err)
		return
	}
	hw := evidence.NewHashingWriter(f)
	cctx, cancel := context.WithTimeout(ctx, r.timeout(a))
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, a.Cmd[1:]...)
	cmd.Env = trustedEnv()
	cmd.Stdout = hw
	var stderr bytes.Buffer
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: 4096}
	runErr := cmd.Run()
	closeErr := f.Close()

	e.File, e.SHA256, e.Size = rel, hw.Sum(), hw.Size()
	e.Finished = time.Now().UTC()
	if cmd.ProcessState != nil {
		code := cmd.ProcessState.ExitCode()
		e.ExitCode = &code
	}
	msg := strings.TrimSpace(stderr.String())
	switch {
	case cctx.Err() == context.DeadlineExceeded:
		e.Status, e.Error = evidence.StatusParcial, "tempo limite excedido"
	case runErr != nil || closeErr != nil:
		e.Status = evidence.StatusParcial
		e.Error = joinErr(runErr, closeErr, msg)
		if e.Size == 0 {
			e.Status = evidence.StatusFalha
		}
	default:
		e.Status = evidence.StatusOK
		if msg != "" {
			r.Log.Printf("    stderr: %s", oneLine(msg))
		}
	}
	r.add(e)
	r.Log.Printf("    %s (%d bytes) sha256=%s", e.Status, e.Size, e.SHA256)
	if e.Error != "" && e.Status != evidence.StatusOK {
		r.Log.Printf("    erro: %s", oneLine(e.Error))
	}
}

// runExport executa uma ferramenta que grava o próprio arquivo (ex.: wevtutil epl).
func (r *Runner) runExport(ctx context.Context, a Artifact) {
	e := r.base(a)
	rel := filepath.ToSlash(filepath.Clean(a.Output))
	if runtime.GOOS == "windows" {
		rel = r.caixa.acertar(rel)
	}
	full := filepath.Join(r.Dir, filepath.FromSlash(rel))
	args := make([]string, len(a.Export))
	for i, s := range a.Export {
		args[i] = strings.ReplaceAll(s, "{OUT}", full)
	}
	e.Source = strings.Join(args, " ")
	bin, err := resolveBinary(args[0])
	if err != nil {
		e.Status, e.Error = evidence.StatusIndisponivel, err.Error()
		r.add(e)
		r.Log.Printf("    indisponível: %v", err)
		return
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		r.fail(e, err)
		return
	}
	cctx, cancel := context.WithTimeout(ctx, r.timeout(a))
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args[1:]...)
	cmd.Env = trustedEnv()
	out, runErr := cmd.CombinedOutput()
	e.Finished = time.Now().UTC()
	if cmd.ProcessState != nil {
		code := cmd.ProcessState.ExitCode()
		e.ExitCode = &code
	}
	sum, n, hashErr := evidence.HashFile(full)
	if hashErr != nil && os.IsNotExist(hashErr) && notFoundOutput(string(out)) {
		e.Status, e.Error = evidence.StatusIndisponivel, oneLine(strings.TrimSpace(string(out)))
		r.add(e)
		r.Log.Printf("    indisponível: %s", e.Error)
		return
	}
	if hashErr != nil {
		e.Status = evidence.StatusFalha
		e.Error = joinErr(runErr, hashErr, strings.TrimSpace(string(out)))
		r.add(e)
		r.Log.Printf("    falha: %s", oneLine(e.Error))
		return
	}
	e.File, e.SHA256, e.Size = rel, sum, n
	e.Status = evidence.StatusOK
	if runErr != nil {
		e.Status = evidence.StatusParcial
		e.Error = joinErr(runErr, nil, strings.TrimSpace(string(out)))
	}
	if r.Pacote != nil {
		// a ferramenta só sabe gravar em arquivo: ele entra no pacote e sai da pasta
		if err := r.Pacote.AcrescentarArquivo(full, rel); err != nil {
			e.Status, e.Error = evidence.StatusFalha, joinErr(runErr, err, "")
			e.File, e.SHA256, e.Size = "", "", 0
		}
		_ = os.Remove(full)
	}
	r.add(e)
	r.Log.Printf("    %s (%d bytes) sha256=%s", e.Status, e.Size, e.SHA256)
}

func (r *Runner) runFunc(ctx context.Context, a Artifact) {
	e := r.base(a)
	e.Source = "coletor nativo: " + a.ID
	f, rel, err := r.create(a.Output)
	if err != nil {
		r.fail(e, err)
		return
	}
	hw := evidence.NewHashingWriter(f)
	cctx, cancel := context.WithTimeout(ctx, r.timeout(a))
	defer cancel()
	runErr := a.Func(cctx, r.Env, hw)
	closeErr := f.Close()
	e.File, e.SHA256, e.Size = rel, hw.Sum(), hw.Size()
	e.Finished = time.Now().UTC()
	e.Status = evidence.StatusOK
	if runErr != nil || closeErr != nil {
		e.Status = evidence.StatusParcial
		e.Error = joinErr(runErr, closeErr, "")
	}
	r.add(e)
	r.Log.Printf("    %s (%d bytes) sha256=%s", e.Status, e.Size, e.SHA256)
}

// copyPaths copia arquivos para arquivos/<caminho original>, calculando o hash durante a cópia.
func (r *Runner) copyPaths(a Artifact) {
	var matches []string
	for _, p := range a.Paths {
		m, _ := filepath.Glob(expandEnv(p))
		matches = append(matches, m...)
	}
	if len(matches) == 0 {
		e := r.base(a)
		e.Source = strings.Join(a.Paths, ", ")
		e.Status = evidence.StatusIndisponivel
		e.Error = "nenhum arquivo encontrado"
		r.add(e)
		r.Log.Printf("    nenhum arquivo encontrado")
		return
	}
	ok := 0
	for _, src := range matches {
		if r.copyOne(a, src, path2rel(src), src) {
			ok++
		}
	}
	r.Log.Printf("    %d de %d arquivo(s) copiado(s)", ok, len(matches))
}

func (r *Runner) copyOne(a Artifact, src, destRel, display string) bool {
	e := r.base(a)
	e.Source = display
	info, err := os.Stat(src)
	if err != nil {
		r.fail(e, err)
		return false
	}
	if !info.Mode().IsRegular() {
		return false // diretórios e dispositivos não são copiados
	}
	e.SourceMTime = info.ModTime().UTC()
	limite := r.Env.MaxFileSize
	if a.MaxFileSize > 0 {
		limite = a.MaxFileSize
	}
	if limite > 0 && info.Size() > limite {
		e.Status = evidence.StatusIgnorado
		e.Size = info.Size()
		e.Error = fmt.Sprintf("acima do limite de %d MB", limite>>20)
		r.add(e)
		return false
	}
	if r.semEspaco(info.Size()) {
		e.Status = evidence.StatusIgnorado
		e.Size = info.Size()
		e.Error = r.motivoLimite()
		r.add(e)
		return false
	}
	in, err := os.Open(src)
	if err != nil {
		r.fail(e, err)
		return false
	}
	defer in.Close()
	out, rel, err := r.createEm(destRel, info.ModTime())
	if err != nil {
		r.fail(e, err)
		return false
	}
	hw := evidence.NewHashingWriter(out)
	_, cpErr := io.Copy(hw, in)
	clErr := out.Close()
	if r.Pacote == nil {
		_ = os.Chtimes(filepath.Join(r.Dir, filepath.FromSlash(rel)), info.ModTime(), info.ModTime())
	}
	e.File, e.SHA256, e.Size = rel, hw.Sum(), hw.Size()
	e.Finished = time.Now().UTC()
	e.Status = evidence.StatusOK
	if cpErr != nil || clErr != nil {
		e.Status = evidence.StatusParcial
		e.Error = joinErr(cpErr, clErr, "")
	}
	r.add(e)
	return e.Status == evidence.StatusOK
}

func (r *Runner) fail(e evidence.Entry, err error) {
	e.Status = evidence.StatusFalha
	e.Error = err.Error()
	e.Finished = time.Now().UTC()
	r.add(e)
	r.Log.Printf("    falha: %v", err)
}

// path2rel converte um caminho absoluto em arquivos/<caminho> (C:\x\y -> arquivos/C/x/y).
func path2rel(p string) string {
	p = filepath.ToSlash(p)
	p = strings.Replace(p, ":", "", 1)
	p = strings.TrimLeft(p, "/")
	return "arquivos/" + p
}

// trustedDirs são os únicos diretórios de onde executáveis são chamados,
// para não depender de um PATH possivelmente adulterado pelo atacante.
func trustedDirs() []string {
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		return []string{
			filepath.Join(root, "System32"),
			filepath.Join(root, "System32", "WindowsPowerShell", "v1.0"),
			filepath.Join(root, "System32", "wbem"),
		}
	}
	return []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}
}

func trustedEnv() []string {
	if runtime.GOOS == "windows" {
		env := []string{"PATH=" + strings.Join(trustedDirs(), ";")}
		for _, k := range []string{"SystemRoot", "SystemDrive", "windir", "ComputerName", "USERPROFILE", "TEMP", "TMP", "ProgramData", "ProgramFiles"} {
			if v := os.Getenv(k); v != "" {
				env = append(env, k+"="+v)
			}
		}
		return env
	}
	return []string{"PATH=" + strings.Join(trustedDirs(), ":"), "LC_ALL=C", "LANG=C", "COLUMNS=512", "SYSTEMD_PAGER=", "PAGER=cat"}
}

func resolveBinary(name string) (string, error) {
	if filepath.IsAbs(name) {
		if _, err := os.Stat(name); err != nil {
			return "", fmt.Errorf("executável não encontrado: %s", name)
		}
		return name, nil
	}
	for _, d := range trustedDirs() {
		for _, ext := range exeExts() {
			p := filepath.Join(d, name+ext)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p, nil
			}
		}
	}
	return "", fmt.Errorf("executável %q não encontrado nos diretórios confiáveis", name)
}

func exeExts() []string {
	if runtime.GOOS == "windows" {
		return []string{".exe", ""}
	}
	return []string{""}
}

// expandEnv expande %VAR% (estilo Windows) e $VAR.
func expandEnv(s string) string {
	return os.ExpandEnv(expandPercent(s))
}

// expandPercent expande só %VAR%, preservando nomes com $ (metarquivos NTFS como $MFT e $J).
func expandPercent(s string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, "%")
		if i < 0 {
			break
		}
		j := strings.Index(s[i+1:], "%")
		if j < 0 {
			break
		}
		b.WriteString(s[:i])
		b.WriteString(os.Getenv(s[i+1 : i+1+j]))
		s = s[i+2+j:]
	}
	b.WriteString(s)
	return b.String()
}

func joinErr(a, b error, stderr string) string {
	var parts []string
	for _, e := range []error{a, b} {
		if e != nil {
			parts = append(parts, e.Error())
		}
	}
	if stderr != "" {
		parts = append(parts, stderr)
	}
	return strings.Join(parts, "; ")
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", " | ")
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

// limitedBuffer guarda no máximo max bytes de stderr, descartando o resto.
type limitedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); room > 0 {
		if len(p) > room {
			l.buf.Write(p[:room])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

// notFoundOutput reconhece mensagens de fonte inexistente (ex.: canal de log
// não instalado, como o do Sysmon), que não são falhas da coleta.
func notFoundOutput(out string) bool {
	o := strings.ToLower(out)
	for _, m := range []string{"channel could not be found", "canal especificado não foi encontrado", "unable to find the specified registry key"} {
		if strings.Contains(o, m) {
			return true
		}
	}
	return false
}
