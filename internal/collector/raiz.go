package collector

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

// Coleta a partir de um disco montado (coletar -raiz): o sistema de arquivos
// de uma máquina desligada, ou de uma imagem, montado numa pasta da máquina
// do analista. Só valem os artefatos que são arquivos; o que depende da
// máquina ligada (processos, conexões, comandos) fica registrado como
// ignorado, com o motivo.
//
// O cuidado central é nunca sair do disco montado: um link simbólico absoluto
// dentro dele (/etc/resolv.conf -> /run/...) apontaria, se seguido pelo
// sistema, para a máquina do analista. Todo caminho passa por resolverNaRaiz.

const motivoDiscoMontado = "indisponível em disco montado (exige a máquina ligada)"

// nativosDeArquivo são os coletores nativos que só leem arquivos.
var nativosDeArquivo = map[string]bool{"varrer_pastas": true, "bodyfile": true, "alvos_cron": true}

// variaveisDoDisco dá às variáveis de ambiente do Windows o valor que têm num
// disco de sistema, já que as da máquina do analista não servem.
var variaveisDoDisco = map[string]string{
	"systemdrive": `C:`, "systemroot": `C:\Windows`, "windir": `C:\Windows`,
	"programdata": `C:\ProgramData`, "allusersprofile": `C:\ProgramData`,
	"programfiles": `C:\Program Files`, "programfiles(x86)": `C:\Program Files (x86)`,
	"public": `C:\Users\Public`, "userprofile": `C:\Users\*`,
	"appdata": `C:\Users\*\AppData\Roaming`, "localappdata": `C:\Users\*\AppData\Local`,
	"temp": `C:\Users\*\AppData\Local\Temp`, "tmp": `C:\Users\*\AppData\Local\Temp`,
}

// EmDisco diz se a coleta é de um disco montado.
func (e Env) EmDisco() bool { return e.Raiz != "" }

// relativoNoDisco transforma um padrão da definição (com variáveis, letra de
// unidade e barras do sistema de origem) num caminho relativo à raiz, com "/".
func (e Env) relativoNoDisco(padrao string) string {
	p := padrao
	if e.OS == "windows" {
		var b strings.Builder
		for {
			i := strings.Index(p, "%")
			if i < 0 {
				break
			}
			j := strings.Index(p[i+1:], "%")
			if j < 0 {
				break
			}
			b.WriteString(p[:i])
			b.WriteString(variaveisDoDisco[strings.ToLower(p[i+1:i+1+j])])
			p = p[i+2+j:]
		}
		b.WriteString(p)
		p = strings.ReplaceAll(b.String(), `\`, "/")
		if len(p) >= 2 && p[1] == ':' {
			p = p[2:]
		}
	}
	return strings.TrimLeft(path.Clean("/"+p), "/")
}

// originalNoDisco devolve o caminho como ele era na máquina de origem.
func (e Env) originalNoDisco(rel string) string {
	if e.OS == "windows" {
		return `C:\` + strings.ReplaceAll(rel, "/", `\`)
	}
	return "/" + rel
}

// arquivoNoDisco é um arquivo achado no disco montado.
type arquivoNoDisco struct {
	Rel  string // caminho lógico relativo à raiz, com "/"
	Real string // caminho real na máquina do analista, com os links resolvidos dentro do disco
}

// Globs expande os padrões. Na máquina viva, é o filepath.Glob de sempre; no
// disco montado, o casamento é feito dentro da raiz (sem diferenciar
// maiúsculas quando o disco é de Windows). Devolve o caminho a abrir e o
// caminho de origem a registrar.
func (e Env) Globs(padroes []string) (abrir, origem []string) {
	if !e.EmDisco() {
		for _, p := range padroes {
			m, _ := filepath.Glob(expandEnv(p))
			abrir = append(abrir, m...)
		}
		return abrir, abrir
	}
	for _, p := range padroes {
		for _, a := range globNaRaiz(e.Raiz, e.relativoNoDisco(p), e.OS == "windows") {
			abrir = append(abrir, a.Real)
			origem = append(origem, e.originalNoDisco(a.Rel))
		}
	}
	return abrir, origem
}

// NoDisco devolve o caminho real, dentro do disco montado, de um caminho
// absoluto da máquina de origem. Na máquina viva, devolve o próprio caminho.
func (e Env) NoDisco(caminho string) (string, error) {
	if !e.EmDisco() {
		return caminho, nil
	}
	return resolverNaRaiz(e.Raiz, e.relativoNoDisco(caminho))
}

const maxLinksNaRaiz = 40

// resolverNaRaiz resolve um caminho relativo dentro da raiz, seguindo os
// links simbólicos como o sistema de origem os seguiria: link absoluto volta
// para a raiz do disco, não para a da máquina do analista, e ".." não sobe
// além dela. Componente que não existe não é erro: o caminho é devolvido
// como está, e quem abrir recebe o erro de arquivo inexistente.
func resolverNaRaiz(raiz, rel string) (string, error) {
	pendentes := strings.Split(filepath.ToSlash(rel), "/")
	var atual []string
	links := 0
	for len(pendentes) > 0 {
		parte := pendentes[0]
		pendentes = pendentes[1:]
		switch parte {
		case "", ".":
			continue
		case "..":
			if len(atual) > 0 {
				atual = atual[:len(atual)-1]
			}
			continue
		}
		cand := filepath.Join(append(append([]string{raiz}, atual...), parte)...)
		info, err := os.Lstat(cand)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			atual = append(atual, parte)
			continue
		}
		if links++; links > maxLinksNaRaiz {
			return "", fmt.Errorf("links simbólicos demais em %s", rel)
		}
		alvo, err := os.Readlink(cand)
		if err != nil {
			return "", err
		}
		alvo = filepath.ToSlash(alvo)
		if len(alvo) >= 2 && alvo[1] == ':' { // C:\... num disco de Windows
			alvo = alvo[2:]
		}
		if strings.HasPrefix(alvo, "/") {
			atual = nil // link absoluto: recomeça da raiz do disco
		}
		pendentes = append(strings.Split(alvo, "/"), pendentes...)
	}
	return filepath.Join(append([]string{raiz}, atual...)...), nil
}

// globNaRaiz casa o padrão relativo (com "/", "*" e "?" por componente)
// dentro da raiz, resolvendo os links a cada nível.
func globNaRaiz(raiz, padrao string, semCaixa bool) []arquivoNoDisco {
	partes := strings.Split(padrao, "/")
	niveis := []string{""}
	for i, parte := range partes {
		if parte == "" {
			continue
		}
		var proximos []string
		curinga := strings.ContainsAny(parte, "*?[")
		for _, base := range niveis {
			if !curinga && !semCaixa {
				proximos = append(proximos, path.Join(base, parte))
				continue
			}
			real, err := resolverNaRaiz(raiz, base)
			if err != nil {
				continue
			}
			itens, err := os.ReadDir(real)
			if err != nil {
				continue
			}
			for _, it := range itens {
				nome, pad := it.Name(), parte
				if semCaixa {
					nome, pad = strings.ToLower(nome), strings.ToLower(pad)
				}
				if ok, _ := path.Match(pad, nome); ok || (!curinga && nome == pad) {
					proximos = append(proximos, path.Join(base, it.Name()))
				}
			}
		}
		niveis = proximos
		if len(niveis) == 0 || i > 64 {
			break
		}
	}
	sort.Strings(niveis)
	var out []arquivoNoDisco
	for _, rel := range niveis {
		if rel == "" {
			continue
		}
		real, err := resolverNaRaiz(raiz, rel)
		if err != nil {
			continue
		}
		if _, err := os.Stat(real); err != nil {
			continue
		}
		out = append(out, arquivoNoDisco{Rel: rel, Real: real})
	}
	return out
}

// coletarDoDisco trata o artefato numa coleta de disco montado. Devolve
// falso quando o artefato deve seguir o caminho normal (coletor nativo de
// arquivos, que consulta o Env por conta própria).
func (r *Runner) coletarDoDisco(a Artifact) bool {
	var padroes []string
	destino := "" // saída fixa, quando o artefato grava um arquivo só
	switch {
	case len(a.Paths) > 0:
		padroes = a.Paths
	case len(a.Shadow) > 0:
		// Padrões relativos à raiz da unidade: no disco montado são arquivos comuns.
		padroes = a.Shadow
	case len(a.NTFS) > 0:
		for _, p := range a.NTFS {
			// Metarquivos ($MFT, $LogFile) e fluxos nomeados (arquivo:fluxo) só
			// existem para quem lê o volume em modo bruto.
			if strings.Contains(p, "$") || strings.Contains(strings.TrimPrefix(p, `\`), ":") {
				continue
			}
			padroes = append(padroes, p)
		}
		if len(padroes) == 0 {
			r.skip(a, "indisponível em disco montado (metarquivo do NTFS: precisa do volume em modo bruto)")
			return true
		}
	case arquivoDoExport(a) != "":
		// O que o wevtutil ou o "reg save" exportariam é um arquivo no disco.
		destino = a.Output
	case a.Func != nil && nativosDeArquivo[a.Native]:
		return false
	default:
		r.skip(a, motivoDiscoMontado)
		return true
	}

	var achados []arquivoNoDisco
	if destino != "" {
		rel := r.Env.relativoNoDisco(`%SystemRoot%\System32`) + "/" + arquivoDoExport(a)
		padroes = []string{r.Env.originalNoDisco(rel)}
		achados = globNaRaiz(r.Env.Raiz, rel, true)
	}
	for _, p := range padroes {
		if destino != "" {
			break
		}
		achados = append(achados, globNaRaiz(r.Env.Raiz, r.Env.relativoNoDisco(p), r.Env.OS == "windows")...)
	}
	if len(achados) == 0 {
		e := r.base(a)
		e.Source = strings.Join(padroes, ", ")
		e.Status = evidence.StatusIndisponivel
		e.Error = "nenhum arquivo encontrado no disco montado"
		r.add(e)
		r.Log.Printf("    nenhum arquivo encontrado")
		return true
	}
	ok := 0
	for _, f := range achados {
		origem := r.Env.originalNoDisco(f.Rel)
		rel := destino
		if rel == "" {
			// O mesmo desenho da coleta viva: arquivos/C/Windows/... ou arquivos/etc/...
			rel = "arquivos/" + f.Rel
			if r.Env.OS == "windows" {
				rel = "arquivos/C/" + f.Rel
			}
		}
		if r.copyOne(a, f.Real, rel, origem+" (disco montado)") {
			ok++
		}
		if destino != "" {
			break
		}
	}
	r.Log.Printf("    %d de %d arquivo(s) copiado(s)", ok, len(achados))
	return true
}

// arquivoDoExport devolve, relativo a Windows\System32, o arquivo do disco
// que equivale ao que o comando de exportação geraria na máquina ligada:
// "wevtutil epl <canal>" e "reg save HKLM\<hive>". Vazio se não houver.
func arquivoDoExport(a Artifact) string {
	x := a.Export
	switch {
	case len(x) >= 3 && strings.EqualFold(x[0], "wevtutil") && x[1] == "epl":
		// No nome do arquivo, a barra do canal vira "%4".
		return "winevt/Logs/" + strings.ReplaceAll(x[2], "/", "%4") + ".evtx"
	case len(x) >= 3 && strings.EqualFold(x[0], "reg") && x[1] == "save" && strings.HasPrefix(strings.ToUpper(x[2]), `HKLM\`):
		if hive := x[2][5:]; !strings.ContainsAny(hive, `\/`) {
			return "config/" + hive
		}
	}
	return ""
}

// DetectarSistemaDoDisco olha a raiz e diz se o disco é de Windows ou de Linux.
func DetectarSistemaDoDisco(raiz string) (string, error) {
	if len(globNaRaiz(raiz, "Windows/System32", true)) > 0 {
		return "windows", nil
	}
	if len(globNaRaiz(raiz, "etc", false)) > 0 {
		return "linux", nil
	}
	return "", fmt.Errorf("não reconheci um sistema Windows nem Linux em %s (não há Windows\\System32 nem /etc); informe -so", raiz)
}

// HostDoDisco tenta ler o nome da máquina no disco de Linux.
func HostDoDisco(raiz string) string {
	real, err := resolverNaRaiz(raiz, "etc/hostname")
	if err != nil {
		return ""
	}
	b, err := lerLimitado(real, 4096)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0])
}

// mostrar devolve o caminho a registrar para um arquivo achado ao percorrer
// uma pasta: na máquina viva, o próprio caminho; no disco montado, o caminho
// que ele tinha na máquina de origem.
func (e Env) mostrar(raizReal, raizOrigem, p string) string {
	if !e.EmDisco() {
		return p
	}
	resto := filepath.ToSlash(strings.TrimPrefix(p, raizReal))
	if e.OS == "windows" {
		resto = strings.ReplaceAll(resto, "/", `\`)
	}
	return raizOrigem + resto
}
