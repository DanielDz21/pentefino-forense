package remoto

import (
	"encoding/base64"
	"fmt"
	"strings"
	"unicode/utf16"
)

// plataforma monta os comandos de cada passo para o sistema da máquina
// remota. Os mesmos comandos servem a qualquer transporte.
type plataforma interface {
	so() string
	criarPasta() string
	gravar(caminho string) string // conteúdo pela entrada padrão
	sha256(caminho string) string
	executar(bin string, args []string, elevar bool) string
	listar(pasta string) string
	ler(caminho string) string // conteúdo para a saída padrão
	apagar(pasta string) string
	juntar(pasta, nome string) string
	nomeBinario() string
}

func aspas(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

type posix struct{}

func (posix) so() string          { return "linux" }
func (posix) nomeBinario() string { return "pentefino" }
func (posix) criarPasta() string {
	// /var/tmp costuma aceitar execução mesmo quando /tmp é montado com noexec
	return `umask 077; d=$(mktemp -d /var/tmp/.pentefino-XXXXXXXX 2>/dev/null || mktemp -d /tmp/.pentefino-XXXXXXXX) && echo "$d"`
}
func (posix) gravar(c string) string {
	return "umask 077; cat > " + aspas(c) + " && chmod 700 " + aspas(c)
}
func (posix) sha256(c string) string {
	return "sha256sum " + aspas(c) + " | cut -c1-64"
}
func (posix) executar(bin string, args []string, elevar bool) string {
	var b strings.Builder
	if elevar {
		b.WriteString("sudo -n ")
	}
	b.WriteString(aspas(bin))
	for _, a := range args {
		b.WriteString(" " + aspas(a))
	}
	return b.String()
}
func (posix) listar(p string) string {
	return "find " + aspas(p) + " -maxdepth 1 -type f -exec basename {} \\;"
}
func (posix) ler(c string) string { return "cat " + aspas(c) }
func (posix) apagar(p string) string {
	// com sudo, os arquivos da coleta pertencem ao root
	return "rm -rf " + aspas(p) + " 2>/dev/null || sudo -n rm -rf " + aspas(p) + "; test ! -e " + aspas(p) + " && echo apagado"
}
func (posix) juntar(p, n string) string { return strings.TrimRight(p, "/") + "/" + n }

type windows struct{}

// ps embrulha um script em powershell -EncodedCommand, que dispensa aspas.
func ps(script string) string {
	u := utf16.Encode([]rune("$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';" + script))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + base64.StdEncoding.EncodeToString(b)
}

func aspasPS(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func (windows) so() string          { return "windows" }
func (windows) nomeBinario() string { return "pentefino.exe" }
func (windows) criarPasta() string {
	return ps(`$d=Join-Path $env:SystemRoot ('Temp\pentefino-'+[guid]::NewGuid().ToString('N'));New-Item -ItemType Directory -Path $d|Out-Null;[Console]::Out.Write($d)`)
}
func (windows) gravar(c string) string {
	return ps(fmt.Sprintf(`$i=[Console]::OpenStandardInput();$o=[IO.File]::Create(%s);$i.CopyTo($o);$o.Close()`, aspasPS(c)))
}
func (windows) sha256(c string) string {
	return ps(fmt.Sprintf(`[Console]::Out.Write((Get-FileHash -Algorithm SHA256 -LiteralPath %s).Hash.ToLower())`, aspasPS(c)))
}
func (windows) executar(bin string, args []string, _ bool) string {
	var b strings.Builder
	b.WriteString("& " + aspasPS(bin))
	for _, a := range args {
		b.WriteString(" " + aspasPS(a))
	}
	b.WriteString(";exit $LASTEXITCODE")
	return ps(b.String())
}
func (windows) listar(p string) string {
	return ps(fmt.Sprintf(`Get-ChildItem -File -LiteralPath %s|ForEach-Object{[Console]::Out.WriteLine($_.Name)}`, aspasPS(p)))
}
func (windows) ler(c string) string {
	return ps(fmt.Sprintf(`$f=[IO.File]::OpenRead(%s);$o=[Console]::OpenStandardOutput();$f.CopyTo($o);$o.Flush();$f.Close()`, aspasPS(c)))
}
func (windows) apagar(p string) string {
	return ps(fmt.Sprintf(`Remove-Item -Recurse -Force -LiteralPath %s;if(-not(Test-Path -LiteralPath %s)){[Console]::Out.Write('apagado')}`, aspasPS(p), aspasPS(p)))
}
func (windows) juntar(p, n string) string { return strings.TrimRight(p, `\`) + `\` + n }

// identificar interpreta a resposta da sondagem inicial.
const sondagem = `uname -sm 2>/dev/null && id -u || echo WINDOWS %PROCESSOR_ARCHITECTURE%`

func identificar(saida string) (p plataforma, arq string, root bool, err error) {
	linhas := strings.Fields(strings.ToLower(strings.TrimSpace(saida)))
	arqs := map[string]string{"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
	switch {
	case len(linhas) >= 2 && linhas[0] == "linux":
		if arq = arqs[linhas[1]]; arq == "" {
			return nil, "", false, fmt.Errorf("arquitetura não suportada: %s", linhas[1])
		}
		return posix{}, arq, len(linhas) >= 3 && linhas[2] == "0", nil
	case len(linhas) >= 2 && linhas[0] == "windows":
		if arq = arqs[linhas[1]]; arq == "" {
			return nil, "", false, fmt.Errorf("arquitetura não suportada: %s", linhas[1])
		}
		return windows{}, arq, true, nil
	}
	return nil, "", false, fmt.Errorf("sistema remoto não reconhecido (resposta: %q)", strings.TrimSpace(saida))
}
