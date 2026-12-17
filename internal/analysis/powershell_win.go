package analysis

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/evtx"
)

// PowerShell iniciado com comando codificado (-EncodedCommand). O log clássico
// "Windows PowerShell" vem ligado de fábrica e grava, no evento 400, a linha
// de comando com que o PowerShell foi aberto (HostApplication). É a única
// marca do comando codificado numa máquina sem auditoria de processos: o
// evento 4104, quando existe, mostra o código já decodificado.

// prefixoDoColetor é o começo de todo script que a própria coleta manda ao
// PowerShell (internal/collector/windows.go, função ps). Um teste confere que
// as duas pontas continuam iguais.
const prefixoDoColetor = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; "

const maxAchadosPSCodificado = 20

var (
	rePSHost       = regexp.MustCompile(`HostApplication=([^\r\n]*)`)
	rePSHostID     = regexp.MustCompile(`HostId=([0-9a-fA-F-]{36})`)
	rePSCodificado = regexp.MustCompile(`(?i)\s[-/]([a-z]+)\s+["']?([A-Za-z0-9+/]{16,}={0,2})`)
)

// comandoCodificado procura o parâmetro -EncodedCommand (ou qualquer
// abreviação aceita pelo PowerShell: -e, -ec, -enc...) numa linha de comando e
// devolve o texto decodificado. ok é falso quando a linha não tem o parâmetro.
func comandoCodificado(linha string) (decodificado string, ok bool) {
	for _, m := range rePSCodificado.FindAllStringSubmatch(linha, -1) {
		nome := strings.ToLower(m[1])
		if nome != "ec" && !strings.HasPrefix("encodedcommand", nome) {
			continue
		}
		bruto, err := base64.StdEncoding.DecodeString(m[2])
		if err != nil {
			bruto, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(m[2], "="))
		}
		if err != nil || len(bruto) < 2 {
			return "", true // tem o parâmetro, mas o conteúdo não decodifica
		}
		u := make([]uint16, len(bruto)/2)
		for i := range u {
			u[i] = uint16(bruto[2*i]) | uint16(bruto[2*i+1])<<8
		}
		return string(utf16.Decode(u)), true
	}
	return "", false
}

// inicioPS é um evento 400 já reduzido ao que a regra usa.
type inicioPS struct {
	horario time.Time
	hostID  string
	linha   string
}

type grupoPS struct {
	decodificado string
	linha        string
	vezes        int
	primeiro     time.Time
	ultimo       time.Time
}

// achadosPSCodificado junta os inícios do PowerShell com comando codificado,
// um achado por comando distinto. As chamadas da própria ferramenta (desta
// coleta ou de uma anterior, como a da linha de base) ficam de fora, a não
// ser que o resto do script case com um padrão suspeito.
func achadosPSCodificado(inicios []inicioPS, arq string) []Achado {
	grupos := map[string]*grupoPS{}
	vistos := map[string]bool{}
	for _, in := range inicios {
		dec, ok := comandoCodificado(in.linha)
		if !ok {
			continue
		}
		if in.hostID != "" {
			if vistos[in.hostID] {
				continue
			}
			vistos[in.hostID] = true
		}
		if resto, seu := strings.CutPrefix(dec, prefixoDoColetor); seu {
			if _, suspeito := casar(padroesCmdWindows, resto); !suspeito {
				continue
			}
		}
		k := dec
		if k == "" {
			k = in.linha
		}
		g := grupos[k]
		if g == nil {
			g = &grupoPS{decodificado: dec, linha: in.linha, primeiro: in.horario}
			grupos[k] = g
		}
		g.vezes++
		if in.horario.Before(g.primeiro) {
			g.primeiro = in.horario
		}
		if in.horario.After(g.ultimo) {
			g.ultimo = in.horario
		}
	}
	lista := make([]*grupoPS, 0, len(grupos))
	for _, g := range grupos {
		lista = append(lista, g)
	}
	sort.Slice(lista, func(i, j int) bool {
		if !lista[i].ultimo.Equal(lista[j].ultimo) {
			return lista[i].ultimo.After(lista[j].ultimo)
		}
		return lista[i].decodificado < lista[j].decodificado
	})
	var as []Achado
	for i, g := range lista {
		if i == maxAchadosPSCodificado {
			break
		}
		sev, tecnica, motivo := Media, "T1027", ""
		if pp, ok := casar(padroesCmdWindows, g.decodificado); ok && g.decodificado != "" {
			sev = max(sev, pp.sev)
			motivo = " O comando decodificado contém " + pp.motivo + "."
		}
		trecho := "decodificado: " + resumir(g.decodificado, 500)
		if g.decodificado == "" {
			trecho = "o conteúdo não pôde ser decodificado; linha de comando: " + resumir(g.linha, 500)
		}
		if g.vezes > 1 {
			trecho = fmt.Sprintf("%d vezes, de %s a %s UTC | %s", g.vezes,
				g.primeiro.UTC().Format("2006-01-02 15:04:05"), g.ultimo.UTC().Format("2006-01-02 15:04:05"), trecho)
		}
		soma := sha256.Sum256([]byte(g.decodificado + "\x00" + g.linha))
		as = append(as, novo("win.evento.powershell_codificado", sev, "execucao", tecnica,
			"PowerShell iniciado com comando codificado (evento 400)",
			"O PowerShell foi aberto com o comando escondido em Base64 (-EncodedCommand). Ferramentas de administração também fazem isso, mas é a forma mais comum de esconder o que um script faz."+motivo+" A evidência mostra o comando já decodificado.",
			"Leia o comando decodificado, descubra quem o disparou (tarefa agendada, serviço, outro programa) e procure o mesmo comando em outras máquinas.").
			com(arq, trecho).em(g.ultimo).chave("pscod|"+hex.EncodeToString(soma[:8])))
	}
	return as
}

// regrasPSCodificado lê o log clássico do PowerShell da coleta. Erro de
// leitura não vira aviso aqui: o Sigma lê os mesmos arquivos e já avisa.
func regrasPSCodificado(c *Coleta) []Achado {
	var as []Achado
	for _, ent := range c.Manifest.Entries {
		arq := ent.File
		base := strings.ToLower(path.Base(arq))
		if !strings.HasSuffix(base, ".evtx") || !strings.Contains(strings.ReplaceAll(base, " ", "_"), "windows_powershell") {
			continue
		}
		ra, tam, fechar, err := c.AbrirAleatorio(arq)
		if err != nil {
			continue
		}
		var inicios []inicioPS
		_, _ = evtx.Ler(ra, tam, func(e evtx.Evento) error {
			if e.EventID != 400 {
				return nil
			}
			for _, v := range e.Dados {
				m := rePSHost.FindStringSubmatch(v)
				if m == nil {
					continue
				}
				in := inicioPS{horario: e.Horario, linha: strings.TrimSpace(m[1])}
				if id := rePSHostID.FindStringSubmatch(v); id != nil {
					in.hostID = strings.ToLower(id[1])
				}
				inicios = append(inicios, in)
				break
			}
			return nil
		})
		fechar()
		as = append(as, achadosPSCodificado(inicios, arq)...)
	}
	return as
}
