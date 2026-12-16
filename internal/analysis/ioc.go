package analysis

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var regexpAuth = regexp.MustCompile(`(?i)sshd|sudo|useradd|usermod|userdel|passwd|groupadd|\bsu\[|polkit|login\[`)

// IOCs são indicadores de comprometimento informados pelo analista.
type IOCs struct {
	Hashes   map[string]string // hash (minúsculo) -> descrição
	IPs      map[string]string
	Dominios map[string]string
}

var reHash = regexp.MustCompile(`^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$`)

// CarregarIOCs lê um arquivo texto com um indicador por linha.
// Formato: indicador [# descrição]. Hashes MD5/SHA-1/SHA-256, IPs e domínios.
func CarregarIOCs(caminho string) (*IOCs, error) {
	f, err := os.Open(caminho)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	iocs := &IOCs{Hashes: map[string]string{}, IPs: map[string]string{}, Dominios: map[string]string{}}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		ind, desc, _ := strings.Cut(l, "#")
		ind, desc = strings.TrimSpace(strings.Fields(ind + " ")[0]), strings.TrimSpace(desc)
		// aceita a notação "desarmada" comum em relatórios: 1.2.3[.]4, exemplo[.]com, hxxp://
		ind = strings.NewReplacer("[.]", ".", "(.)", ".", "hxxp", "http").Replace(ind)
		if u := regexp.MustCompile(`^https?://([^/:]+)`).FindStringSubmatch(ind); u != nil {
			ind = u[1]
		}
		switch {
		case reHash.MatchString(ind):
			iocs.Hashes[strings.ToLower(ind)] = desc
		case net.ParseIP(ind) != nil:
			iocs.IPs[ind] = desc
		case strings.Contains(ind, "."):
			iocs.Dominios[strings.ToLower(ind)] = desc
		}
	}
	return iocs, sc.Err()
}

// Total devolve a quantidade de indicadores.
func (i *IOCs) Total() int { return len(i.Hashes) + len(i.IPs) + len(i.Dominios) }

var reTokenHash = regexp.MustCompile(`\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b`)

// regrasIOC procura os indicadores em toda a coleta: hashes do manifesto,
// hashes nas listagens (processos, temporários) e texto de rede, DNS e logs.
func regrasIOC(c *Coleta, iocs *IOCs) []Achado {
	if iocs == nil || iocs.Total() == 0 {
		return nil
	}
	var as []Achado
	vistos := map[string]bool{}
	achou := func(ind, tipo, desc, arq, trecho string) {
		k := ind + "|" + arq
		if vistos[k] {
			return
		}
		vistos[k] = true
		titulo := "Indicador de comprometimento encontrado (" + tipo + "): " + ind
		if desc != "" {
			titulo += " (" + desc + ")"
		}
		as = append(as, novo("ioc."+tipo, Critica, "ioc", "", titulo,
			"Um indicador da lista informada para esta análise aparece na coleta. A lista normalmente vem de inteligência de ameaças ou de outro incidente.",
			"Trate a máquina como comprometida, isole-a e procure o mesmo indicador nas demais.").com(arq, resumir(trecho, 400)))
	}
	// hashes de arquivos coletados
	for _, e := range c.Manifest.Entries {
		if d, ok := iocs.Hashes[e.SHA256]; ok {
			achou(e.SHA256, "hash", d, e.File, e.Source)
		}
	}
	// varredura de texto em todos os arquivos textuais da coleta
	for _, e := range c.Manifest.Entries {
		f := e.File
		lf := strings.ToLower(f)
		if f == "" || e.Size > 64<<20 || strings.HasPrefix(lf, "registro/") || strings.HasPrefix(lf, "memoria/") ||
			strings.HasSuffix(lf, ".evtx") || strings.HasSuffix(lf, ".pf") || strings.HasSuffix(lf, ".hve") || strings.HasSuffix(lf, ".dat") || strings.HasSuffix(lf, "$mft") {
			continue
		}
		for _, l := range c.Linhas(f) {
			if len(iocs.Hashes) > 0 {
				for _, h := range reTokenHash.FindAllString(l, -1) {
					if d, ok := iocs.Hashes[strings.ToLower(h)]; ok {
						achou(strings.ToLower(h), "hash", d, f, l)
					}
				}
			}
			ll := strings.ToLower(l)
			for ip, d := range iocs.IPs {
				if strings.Contains(l, ip) && regexp.MustCompile(`(^|[^0-9.])`+regexp.QuoteMeta(ip)+`($|[^0-9])`).MatchString(l) {
					achou(ip, "ip", d, f, l)
				}
			}
			for dom, d := range iocs.Dominios {
				if strings.Contains(ll, dom) {
					achou(dom, "dominio", d, f, l)
				}
			}
		}
	}
	return as
}

// regrasYARA executa o binário yara (instalado na máquina do analista) sobre
// os arquivos coletados. A coleta é extraída para uma pasta temporária se for .zip.
func regrasYARA(c *Coleta, regras string, mem *ResumoMemoria) (as []Achado, avisos []string, err error) {
	if regras == "" {
		return nil, nil, nil
	}
	bin, err := exec.LookPath("yara")
	if err != nil {
		if bin, err = exec.LookPath("yara64"); err != nil {
			return nil, nil, fmt.Errorf("binário yara não encontrado no PATH (instale em https://virustotal.github.io/yara/)")
		}
	}
	dir, err := os.MkdirTemp("", "pentefino-yara-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(dir)
	for _, e := range c.Manifest.Entries {
		if !strings.HasPrefix(e.File, "arquivos/") && !strings.HasPrefix(e.File, "memoria/") {
			continue
		}
		dst := filepath.Join(dir, filepath.FromSlash(e.File))
		os.MkdirAll(filepath.Dir(dst), 0o700)
		src, err := c.fsys.Open(e.File)
		if err != nil {
			continue
		}
		out, err := os.Create(dst)
		if err == nil {
			io.Copy(out, src)
			out.Close()
		}
		src.(fs.File).Close()
	}
	// Com a imagem de memória legível, o YARA examina também as regiões de
	// cada processo: o resultado diz em qual processo a regra casou.
	var daMemoria map[string]string
	arqMem := arqRAM
	if mem != nil && mem.Sistema == "windows" {
		arqMem = arqRAMWin
	}
	if mem != nil && mem.despejar != nil {
		var erroDespejo error
		var cortado bool
		if daMemoria, cortado, erroDespejo = mem.despejar(dir); cortado {
			avisos = append(avisos, fmt.Sprintf("YARA: a memória dos processos passou do limite de %d GiB; as regiões dos últimos processos da lista não foram examinadas uma a uma (a imagem bruta foi).", maxDespejoTotal>>30))
		}
		if erroDespejo != nil {
			avisos = append(avisos, "YARA: as regiões de memória dos processos não foram examinadas ("+erroDespejo.Error()+"); as regras rodaram só sobre os arquivos da coleta e a imagem bruta.")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-r", "-s", "-w", regras, dir)
	var outb, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &outb, &errb
	if err := cmd.Run(); err != nil && outb.Len() == 0 {
		return nil, avisos, fmt.Errorf("yara: %v %s", err, strings.TrimSpace(errb.String()))
	}
	var atual *Achado
	for _, l := range strings.Split(outb.String(), "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" {
			continue
		}
		if !strings.HasPrefix(l, "0x") {
			regra, arq, _ := strings.Cut(l, " ")
			rel, _ := filepath.Rel(dir, arq)
			if onde, ok := daMemoria[filepath.ToSlash(rel)]; ok {
				as = append(as, novo("yara.memoria", Alta, "malware", "", "Regra YARA casou na memória: "+regra+", "+onde,
					"Uma das regras YARA informadas reconheceu o conteúdo de uma região de memória deste processo, lida da imagem de memória. O que casa na memória pode não existir em arquivo nenhum do disco.",
					"Analise o processo e a regra; confirme se não é falso positivo. A região pode ser extraída da imagem com o Volatility (linux.proc.Maps --dump ou windows.vadinfo --dump).").
					com(arqMem, "regra "+regra+" em "+onde).chave(regra+"|"+onde))
				atual = &as[len(as)-1]
				continue
			}
			a := novo("yara", Alta, "malware", "", "Regra YARA casou: "+regra+" em "+filepath.ToSlash(rel),
				"Uma das regras YARA informadas reconheceu o conteúdo deste arquivo.", "Analise o arquivo e a regra; confirme se não é falso positivo.").
				com(filepath.ToSlash(rel), "regra "+regra)
			as = append(as, a)
			atual = &as[len(as)-1]
		} else if atual != nil && len(atual.Evidencias) < 6 {
			*atual = atual.com(atual.Evidencias[0].Arquivo, l)
		}
	}
	return as, avisos, nil
}

// gravarArquivo grava um arquivo dentro de uma pasta, criando as subpastas.
// gravarComBuracos grava b pulando as páginas zeradas (arquivo esparso): o
// arquivo tem o tamanho e as posições da região, mas só o conteúdo ocupa
// disco. Devolve os bytes de conteúdo gravados.
func gravarComBuracos(dir, rel string, b []byte) (int, error) {
	dst := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return 0, err
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n := 0
	for i := 0; i < len(b); i += 4096 {
		pg := b[i:min(i+4096, len(b))]
		if len(bytes.TrimRight(pg, "\x00")) == 0 {
			continue
		}
		if _, err := f.WriteAt(pg, int64(i)); err != nil {
			return n, err
		}
		n += len(pg)
	}
	return n, f.Truncate(int64(len(b)))
}

func gravarArquivo(dir, rel string, b []byte) error {
	dst := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o600)
}
