package analysis

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/memoria"
)

// Leitura mais funda da memória: módulos do kernel, soquetes e conteúdo das
// regiões injetadas. Tudo comparado com o que a coleta viu pela máquina viva.

const (
	maxRegiaoExtraida   = 4 << 20  // por região
	maxRegioesExtraidas = 64 << 20 // por análise
	maxNumRegioes       = 64
	pastaRegioes        = "memoria_regioes"
)

// RegiaoExtraida é o conteúdo de uma região de memória suspeita, tirado da
// imagem para análise. Vai para a pasta memoria_regioes da análise.
type RegiaoExtraida struct {
	PID       int    `json:"pid"`
	Processo  string `json:"processo"`
	Inicio    uint64 `json:"inicio"`
	Fim       uint64 `json:"fim"`
	Protecao  string `json:"protecao"`
	Arquivo   string `json:"arquivo"` // dentro da pasta da análise
	SHA256    string `json:"sha256"`
	Bytes     int    `json:"bytes"`
	Paginas   int    `json:"paginas_lidas"` // as que estavam na memória; o resto vem zerado
	Cortada   bool   `json:"cortada,omitempty"`
	Motivo    string `json:"motivo"`
	Regra     string `json:"regra"`
	Conteudo  []byte `json:"-"`
	Descricao string `json:"-"`
}

// reRedeCrua: programas que abrem soquete bruto ou de pacote no uso normal.
var reRedeCrua = regexp.MustCompile(`(?i)^(dhclient|dhcpcd|systemd-network|systemd-resolve|NetworkManager|wpa_supplicant|tcpdump|dumpcap|wireshark|tshark|lldpd|avahi-daemon|arping|ping|ping6|traceroute|mtr|mtr-packet|nmap|suricata|snort|zeek|ntopng|keepalived|bird|zebra|ospfd|bgpd|chronyd|ptp4l|udhcpc|udhcpd|dnsmasq|hostapd|iwd|connmand|ModemManager|pppd|openvpn|strongswan|charon|radvd|conntrackd|falco|auditbeat|packetbeat|osqueryd)$`)

func novaRegiao(pid int, nome string, ini, fim uint64, prot, regra, motivo string, b []byte, paginas int, cortada bool) RegiaoExtraida {
	s := sha256.Sum256(b)
	limpo := regexp.MustCompile(`[^A-Za-z0-9._-]`).ReplaceAllString(nome, "_")
	return RegiaoExtraida{PID: pid, Processo: nome, Inicio: ini, Fim: fim, Protecao: prot, Regra: regra, Motivo: motivo,
		Arquivo: fmt.Sprintf("%s/%d_%s_%x-%x.bin", pastaRegioes, pid, limpo, ini, fim), SHA256: hex.EncodeToString(s[:]), Bytes: len(b), Paginas: paginas, Cortada: cortada, Conteudo: b,
		Descricao: fmt.Sprintf("memória do processo %s (PID %d), região %x-%x %s", nome, pid, ini, fim, prot)}
}

// fundoLinux acrescenta ao resumo os módulos do kernel, os soquetes e as
// regiões injetadas, e devolve os achados e avisos.
func fundoLinux(c *Coleta, k *memoria.Kernel, ps []memoria.Processo, res *ResumoMemoria, emConteiner bool) ([]Achado, []string) {
	var as []Achado
	var avisos []string

	// Módulos do kernel.
	ms, err := k.Modulos()
	if err != nil {
		avisos = append(avisos, fmt.Sprintf("Memória RAM: os módulos do kernel foram lidos só em parte (%d): %v. Com a lista incompleta, a análise não aponta módulo escondido.", len(ms), err))
	}
	res.Modulos, res.TotalModulos = ms, len(ms)
	naColeta := map[string]bool{}
	temListagem := c.Existe("sistema/modules.txt")
	for _, l := range strings.Split(string(c.Ler("sistema/modules.txt")), "\n") {
		if f := strings.Fields(l); len(f) > 0 {
			naColeta[f[0]] = true
		}
	}
	var foraDaListagem []memoria.Modulo
	for _, m := range ms {
		if m.Escondido() {
			res.ModulosEscondidos++
			as = append(as, novo("lnx.memoria.modulo_escondido", Critica, "evasao", "T1014",
				"Módulo do kernel escondido: "+m.Nome,
				"O módulo está carregado no kernel (tem registro em /sys/module, lido da memória) mas não está na lista de módulos, a que o lsmod e o /proc/modules mostram. Um módulo só sai dessa lista se ele mesmo se tirar de lá, e é isso que um rootkit de kernel faz para não ser visto.",
				"Trate a máquina como comprometida no nível do kernel: nada do que ela informa sobre si mesma é confiável. Isole-a, preserve a imagem de memória e o disco, e reinstale o sistema depois da análise. Confirme com o Volatility (linux.check_modules).").
				com(arqRAM, fmt.Sprintf("%s base %#x, %d bytes, estado %s, fora da árvore do kernel: %v, sem assinatura: %v", m.Nome, m.Base, m.Tamanho, m.Estado, m.ForaDaArvore, m.SemAssinatura)).chave(m.Nome))
			continue
		}
		// O módulo do LiME é carregado pela própria captura da memória.
		if temListagem && len(naColeta) > 0 && !naColeta[m.Nome] && m.Estado == "ativo" && !strings.HasPrefix(m.Nome, "lime") {
			foraDaListagem = append(foraDaListagem, m)
		}
	}
	res.ModulosForaDaColeta = len(foraDaListagem)
	if len(foraDaListagem) > 0 && len(foraDaListagem) <= maxOcultos && !emConteiner {
		for _, m := range foraDaListagem {
			as = append(as, novo("lnx.memoria.modulo_fora_da_listagem", Alta, "evasao", "T1014",
				"Módulo do kernel na memória que a coleta não listou: "+m.Nome,
				"O módulo está na lista de módulos do kernel, dentro da imagem de memória, mas não apareceu quando a coleta leu /proc/modules. Acontece quando algo altera o que o /proc mostra, e também, sem malícia, quando o módulo foi carregado no intervalo entre a listagem e a captura da memória.",
				"Veja se o módulo vem com o sistema (modinfo) e quando foi carregado (dmesg, journal). Se não houver explicação, trate como rootkit: isole a máquina e analise a imagem de memória.").
				com(arqRAM, fmt.Sprintf("%s base %#x, %d bytes, fora da árvore do kernel: %v, sem assinatura: %v", m.Nome, m.Base, m.Tamanho, m.ForaDaArvore, m.SemAssinatura)).chave(m.Nome))
		}
	} else if len(foraDaListagem) > maxOcultos {
		avisos = append(avisos, fmt.Sprintf("Memória RAM: %d módulos do kernel estão na memória e não na listagem da coleta. São muitos para ser módulo escondido: a listagem e a imagem provavelmente não são do mesmo momento. Veja o memoria_modulos.csv.", len(foraDaListagem)))
	}

	// Soquetes.
	ss, err := k.Soquetes(ps)
	if err != nil {
		avisos = append(avisos, "Memória RAM: os soquetes dos processos não foram lidos: "+err.Error()+".")
	}
	res.Soquetes, res.TotalSoquetes = ss, len(ss)
	porPID := map[int]memoria.Processo{}
	var maisNovo uint64
	for _, p := range ps {
		porPID[p.PID] = p
		maisNovo = max(maisNovo, p.InicioNs)
	}
	escutas := map[string]bool{} // protocolo e porta que a coleta viu
	linhas := c.CSV("rede/conexoes_proc.csv")
	for _, l := range linhas {
		escutas[strings.TrimSuffix(l["protocolo"], "6")+"/"+l["porta_local"]] = true
	}
	var ocultas []memoria.Soquete
	for _, s := range ss {
		p := porPID[s.PID]
		if (s.Familia == "pacote" || strings.HasPrefix(s.Tipo, "bruto")) && !reRedeCrua.MatchString(p.Nome) && !reRedeCrua.MatchString(path.Base(p.Executavel)) {
			res.SoquetesBrutos++
			as = append(as, novo("lnx.memoria.soquete_bruto", Media, "coleta_de_dados", "T1040",
				fmt.Sprintf("Soquete de captura de rede aberto por %s (PID %d)", s.Processo, s.PID),
				"O processo tem um soquete bruto ou de pacote, que enxerga o tráfego da rede sem passar pelas conexões normais. É o que usam os capturadores de tráfego e alguns programas de rede legítimos; este não está na lista dos conhecidos.",
				"Confirme com o responsável pela máquina se o programa é esperado e o que ele faz na rede.").
				com(arqRAM, fmt.Sprintf("PID %d %s descritor %d: %s, %s; executável %s", s.PID, s.Processo, s.Descritor, s.Familia, s.Tipo, p.Executavel)).chave(s.Processo))
		}
		if s.Tipo == "tcp" && s.Estado == "escuta" && s.RedeConhecida && s.RedePrincipal && len(linhas) > 0 &&
			!escutas["tcp/"+strconv.Itoa(s.PortaLocal)] && maisNovo-p.InicioNs >= idadeMinimaOcultoNs {
			ocultas = append(ocultas, s)
		}
	}
	res.EscutasForaDaColeta = len(ocultas)
	if len(ocultas) > 0 && len(ocultas) <= maxOcultos && !emConteiner {
		for _, s := range ocultas {
			p := porPID[s.PID]
			as = append(as, novo("lnx.memoria.escuta_oculta", Alta, "evasao", "T1014",
				fmt.Sprintf("Porta em escuta na memória que a coleta não listou: %d/tcp, de %s (PID %d)", s.PortaLocal, s.Processo, s.PID),
				"O processo tem uma porta TCP em escuta, lida da tabela de arquivos dele na memória, e essa porta não apareceu quando a coleta leu /proc/net. É o que acontece quando um rootkit esconde uma porta de entrada das ferramentas do sistema. Também acontece, sem malícia, se a porta foi aberta no intervalo entre a listagem e a captura da memória.",
				"Não confie nas ferramentas da máquina para conferir: teste a porta a partir de outra máquina, isole o equipamento e analise a imagem de memória.").
				com(arqRAM, fmt.Sprintf("PID %d %s escuta em %s:%d (descritor %d); executável %s; linha de comando: %s", s.PID, s.Processo, s.Local, s.PortaLocal, s.Descritor, p.Executavel, p.LinhaDeComando)).chave(fmt.Sprint(s.PortaLocal)))
		}
	}

	// Conteúdo das regiões anônimas de escrita e execução dos programas que
	// não costumam gerar código: é o trecho que um analista de malware quer.
	total := 0
	for _, p := range ps {
		if p.DoKernel || reJIT.MatchString(p.Nome) || reJIT.MatchString(path.Base(p.Executavel)) {
			continue
		}
		for _, r := range p.Regioes {
			if r.Arquivo != "" || !r.Leitura || !r.Escrita || !r.Execucao || len(res.Regioes) >= maxNumRegioes || total >= maxRegioesExtraidas {
				continue
			}
			b, paginas := k.LerRegiao(p, r, maxRegiaoExtraida)
			if paginas == 0 {
				continue
			}
			total += len(b)
			res.Regioes = append(res.Regioes, novaRegiao(p.PID, p.Nome, r.Inicio, r.Fim, "rwx", "lnx.memoria.regiao_rwx_anonima", "memória anônima com escrita e execução", b, paginas, uint64(len(b)) < r.Fim-r.Inicio))
		}
	}
	sort.SliceStable(res.Regioes, func(i, j int) bool { return res.Regioes[i].PID < res.Regioes[j].PID })
	return as, avisos
}

const (
	maxDespejoRegiao   = 8 << 20
	maxDespejoProcesso = 64 << 20
	maxDespejoTotal    = 4 << 30
	pastaDespejo       = "memoria_processos"
)

// despejador grava, numa pasta temporária, o conteúdo das regiões de memória
// dos processos, para o YARA examinar. Devolve, por arquivo gravado (caminho
// relativo à pasta), a descrição de onde ele veio, e se parou antes do fim por
// ter chegado ao limite de tamanho.
type despejador func(dir string) (descr map[string]string, cortado bool, err error)

// semZerosNoFim corta as páginas zeradas do fim de uma região: são as que não
// estavam na memória, e uma reserva grande quase vazia viraria um arquivo
// enorme de zeros.
func semZerosNoFim(b []byte) []byte {
	n := len(bytes.TrimRight(b, "\x00"))
	return b[:min((n+4095)&^4095, len(b))]
}

// gravarDespejo grava uma região e anota a descrição. Devolve os bytes de
// conteúdo gravados (as páginas zeradas ficam como buraco no arquivo).
//
// A região só é gravada se tiver ao menos uma página de conteúdo ainda não
// visto: as bibliotecas do sistema aparecem iguais em todos os processos e,
// sozinhas, estourariam o limite. O achado aponta o primeiro processo em que
// o conteúdo apareceu; a biblioteca alterada num processo tem página
// diferente e é gravada inteira.
func gravarDespejo(dir string, descr map[string]string, vistos map[[32]byte]bool, pid int, nome string, ini, fim uint64, prot, arquivo string, b []byte) int {
	if len(b) == 0 {
		return 0
	}
	nova := false
	for i := 0; i < len(b); i += 4096 {
		pg := b[i:min(i+4096, len(b))]
		if len(bytes.TrimRight(pg, "\x00")) == 0 {
			continue
		}
		if h := sha256.Sum256(pg); !vistos[h] {
			vistos[h], nova = true, true
		}
	}
	if !nova {
		return 0
	}
	limpo := regexp.MustCompile(`[^A-Za-z0-9._-]`).ReplaceAllString(nome, "_")
	rel := fmt.Sprintf("%s/%d_%s/%x-%x_%s.bin", pastaDespejo, pid, limpo, ini, fim, prot)
	n, err := gravarComBuracos(dir, rel, b)
	if err != nil {
		return 0
	}
	de := "anônima"
	if arquivo != "" {
		de = "de " + arquivo
	}
	descr[rel] = fmt.Sprintf("processo %s (PID %d), região %x-%x %s (%s)", nome, pid, ini, fim, prot, de)
	return n
}

// despejoLinux abre de novo a imagem da coleta e grava as regiões anônimas e
// as executáveis de cada processo.
func despejoLinux(c *Coleta) despejador {
	return func(dir string) (map[string]string, bool, error) {
		tipos, err := memoria.LerBTF(c.Ler(arqBTF))
		if err != nil {
			return nil, false, err
		}
		simbolos, err := memoria.LerKallsyms(strings.NewReader(string(c.Ler(arqKallsyms))))
		if err != nil {
			return nil, false, err
		}
		r, tam, fechar, err := c.AbrirAleatorio(arqRAM)
		if err != nil {
			return nil, false, err
		}
		defer fechar()
		img, err := memoria.AbrirLiME(r, tam)
		if err != nil {
			return nil, false, err
		}
		k, err := memoria.AbrirKernel(img, tipos, simbolos)
		if err != nil {
			return nil, false, err
		}
		ps, _ := k.Processos(true)
		descr := map[string]string{}
		vistos := map[[32]byte]bool{}
		total := 0
		for _, p := range ps {
			doProcesso := 0
			for _, reg := range p.Regioes {
				if p.DoKernel || (reg.Arquivo != "" && !reg.Execucao) || doProcesso >= maxDespejoProcesso || total >= maxDespejoTotal {
					continue
				}
				b, paginas := k.LerRegiao(p, reg, maxDespejoRegiao)
				if paginas == 0 {
					continue
				}
				prot := []byte("---")
				for i, v := range []bool{reg.Leitura, reg.Escrita, reg.Execucao} {
					if v {
						prot[i] = "rwx"[i]
					}
				}
				n := gravarDespejo(dir, descr, vistos, p.PID, p.Nome, reg.Inicio, reg.Fim, string(prot), reg.Arquivo, semZerosNoFim(b))
				doProcesso, total = doProcesso+n, total+n
			}
		}
		return descr, total >= maxDespejoTotal, nil
	}
}
