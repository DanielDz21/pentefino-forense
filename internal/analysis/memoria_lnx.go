package analysis

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/memoria"
)

// Leitura da memória RAM do Linux (experimental): a lista de processos e as
// regiões de memória tiradas das estruturas do kernel, comparadas com o que a
// coleta viu por /proc. Só roda quando a coleta guardou, junto da imagem, o
// BTF e o kallsyms da mesma inicialização.

const (
	arqRAM      = "memoria/ram.lime"
	arqBTF      = "memoria/btf_vmlinux"
	arqKallsyms = "memoria/kallsyms.txt"

	// Um processo só conta como escondido se já existia há este tempo quando a
	// memória foi capturada: os que nascem e morrem durante a coleta não contam.
	idadeMinimaPadraoNs = 10 * 60 * 1e9
	// Com mais faltas que isto, a diferença é de ponto de vista (coleta feita
	// dentro de um contêiner, por exemplo), não de processo escondido.
	maxOcultos    = 5
	maxAchadosRWX = 20
)

// idadeMinimaOcultoNs é variável para o teste, que usa uma máquina recém-ligada.
var idadeMinimaOcultoNs uint64 = idadeMinimaPadraoNs

// reJIT: programas que geram código em tempo de execução e, por isso, têm
// região anônima com escrita e execução no uso normal.
var reJIT = regexp.MustCompile(`(?i)^(java|node|nodejs|deno|bun|firefox|firefox-esr|chrome|chromium|chromium-browser|electron|code|qemu-.*|dotnet|mono|luajit|pypy3?|ruby|julia|gjs|gnome-shell|wine.*|.*-bin|Web Content|WebKit.*|Isolated Web.*|php-fpm.*|erl|beam\.smp)$`)

// ProcessoNaMemoria é um processo lido da imagem de memória.
type ProcessoNaMemoria struct {
	memoria.Processo
	RegioesRWX  int  // regiões anônimas com leitura, escrita e execução
	ForaDaLista bool // está na memória e não na lista que a coleta fez por /proc
}

// ResumoMemoria é o resultado da leitura da imagem de memória.
type ResumoMemoria struct {
	Sistema       string              `json:"sistema"` // "linux" ou "windows"
	Kernel        string              `json:"kernel"`
	Processos     []ProcessoNaMemoria `json:"-"` // memoria_processos.csv (Linux)
	Total         int                 `json:"processos"`
	DoKernel      int                 `json:"threads_do_kernel"`
	ForaDaLista   int                 `json:"fora_da_lista_da_coleta"` // no Windows: ativos fora da lista do kernel
	ComRWX        int                 `json:"com_regiao_rwx_anonima"`
	BytesNaImagem uint64              `json:"bytes_na_imagem"`

	// Leitura mais funda (memoria_fundo.go).
	Modulos             []memoria.Modulo  `json:"-"` // memoria_modulos.csv
	TotalModulos        int               `json:"modulos_do_kernel"`
	ModulosEscondidos   int               `json:"modulos_escondidos"`
	ModulosForaDaColeta int               `json:"modulos_fora_da_listagem"`
	Soquetes            []memoria.Soquete `json:"-"` // memoria_soquetes.csv
	TotalSoquetes       int               `json:"soquetes"`
	EscutasForaDaColeta int               `json:"portas_em_escuta_fora_da_listagem"`
	SoquetesBrutos      int               `json:"soquetes_de_captura"`
	Regioes             []RegiaoExtraida  `json:"regioes_extraidas,omitempty"` // conteúdo em memoria_regioes/

	despejar despejador // grava as regiões dos processos para o YARA

	// Só no Windows.
	ProcessosWin []ProcessoWindowsNaMemoria `json:"-"` // memoria_processos.csv
	ModulosWin   []ModuloWindowsNaMemoria   `json:"-"` // memoria_modulos.csv
	Encerrados   int                        `json:"encerrados_ainda_na_memoria,omitempty"`
	ForaDaColeta int                        `json:"na_memoria_e_fora_da_listagem,omitempty"`
}

// analisarMemoriaLinux devolve nil e um aviso quando há imagem e ela não pôde
// ser lida: memória não analisada nunca vira "nada encontrado".
func analisarMemoriaLinux(c *Coleta) (*ResumoMemoria, []Achado, []string) {
	if !c.Existe(arqRAM) {
		return nil, nil, nil
	}
	nao := func(motivo string, a ...any) (*ResumoMemoria, []Achado, []string) {
		return nil, nil, []string{"Memória RAM capturada, mas NÃO analisada: " + fmt.Sprintf(motivo, a...) + ". A imagem continua no pacote para análise com o Volatility."}
	}
	if !c.Existe(arqBTF) || !c.Existe(arqKallsyms) {
		return nao("a coleta não guardou os tipos (%s) e os endereços (%s) do kernel", arqBTF, arqKallsyms)
	}
	tipos, err := memoria.LerBTF(c.Ler(arqBTF))
	if err != nil {
		return nao("%v", err)
	}
	simbolos, err := memoria.LerKallsyms(bytes.NewReader(c.Ler(arqKallsyms)))
	if err != nil {
		return nao("%v", err)
	}
	r, tam, fechar, err := c.AbrirAleatorio(arqRAM)
	if err != nil {
		return nao("%v", err)
	}
	defer fechar()
	img, err := memoria.AbrirLiME(r, tam)
	if err != nil {
		return nao("%v", err)
	}
	k, err := memoria.AbrirKernel(img, tipos, simbolos)
	if err != nil {
		return nao("%v", err)
	}
	ps, err := k.Processos(true)
	if err != nil && len(ps) == 0 {
		return nao("%v", err)
	}
	var avisos []string
	if err != nil {
		avisos = append(avisos, fmt.Sprintf("Memória RAM: a lista de processos foi lida só em parte (%d processos): %v.", len(ps), err))
	}
	res := &ResumoMemoria{Sistema: "linux", Kernel: k.Versao, Total: len(ps), BytesNaImagem: img.Total()}

	// O que a coleta viu por /proc, para comparar.
	type visto struct{ nome, apagado string }
	naColeta := map[int]visto{}
	for _, l := range c.CSV("processos/processos_proc.csv") {
		if pid, err := strconv.Atoi(l["pid"]); err == nil {
			naColeta[pid] = visto{l["nome"], l["exe_apagado"]}
		}
	}
	var maisNovo uint64
	for _, p := range ps {
		maisNovo = max(maisNovo, p.InicioNs)
	}
	var as []Achado
	var ocultos []ProcessoNaMemoria
	rwx := 0
	for _, p := range ps {
		pm := ProcessoNaMemoria{Processo: p}
		if p.DoKernel {
			res.DoKernel++
		}
		for _, reg := range p.Regioes {
			if reg.Arquivo == "" && reg.Leitura && reg.Escrita && reg.Execucao {
				pm.RegioesRWX++
			}
		}
		v, tem := naColeta[p.PID]
		if len(naColeta) > 0 && !tem && !p.Encerrando && p.PID > 0 && maisNovo-p.InicioNs >= idadeMinimaOcultoNs {
			pm.ForaDaLista = true
			res.ForaDaLista++
			ocultos = append(ocultos, pm)
		}
		quem := fmt.Sprintf("%s (PID %d)", p.Nome, p.PID)
		if pm.RegioesRWX > 0 {
			res.ComRWX++
			if rwx++; rwx <= maxAchadosRWX {
				sev, expl := Media, "O processo tem memória anônima (sem arquivo por trás) que pode ser escrita e executada ao mesmo tempo. É onde fica código injetado ou desempacotado em memória. Alguns programas legítimos fazem isso; este não está na lista dos conhecidos."
				if reJIT.MatchString(p.Nome) || reJIT.MatchString(path.Base(p.Executavel)) {
					sev, expl = Baixa, "O processo tem memória anônima que pode ser escrita e executada ao mesmo tempo. Neste programa isso é esperado: ele gera código em tempo de execução."
				}
				a := novo("lnx.memoria.regiao_rwx_anonima", sev, "evasao", "T1055",
					fmt.Sprintf("Memória anônima com escrita e execução em %s", quem), expl,
					"Confirme com o responsável pela máquina se o programa é esperado. Se não for, extraia a região da imagem de memória (Volatility, linux.malfind) e analise o conteúdo.")
				for _, reg := range p.Regioes {
					if reg.Arquivo == "" && reg.Leitura && reg.Escrita && reg.Execucao {
						a = a.com(arqRAM, fmt.Sprintf("%x-%x rwx (anônima, %d KiB) executável: %s", reg.Inicio, reg.Fim, (reg.Fim-reg.Inicio)/1024, p.Executavel))
						break
					}
				}
				as = append(as, a.chave(p.Nome))
			}
		}
		// Executável apagado que a listagem por /proc não mostrou como apagado.
		if p.ExecutavelApagado && tem && v.apagado != "true" {
			as = append(as, novo("lnx.memoria.exe_apagado", Alta, "evasao", "T1070.004",
				"Executável apagado visto só na memória: "+quem,
				"Na memória do kernel, o arquivo executável deste processo não tem mais nome no disco, mas a listagem de processos da coleta não mostrou isso. A diferença pode vir de uma troca de arquivo entre os dois momentos ou de algo que altera o que /proc mostra.",
				"Compare o processo no relatório com a imagem de memória e recupere o executável pelo /proc/PID/exe se a máquina ainda estiver ligada.").
				com(arqRAM, fmt.Sprintf("PID %d %s executável %s (apagado) linha de comando: %s", p.PID, p.Nome, p.Executavel, p.LinhaDeComando)))
		}
		res.Processos = append(res.Processos, pm)
	}
	sort.Slice(res.Processos, func(i, j int) bool { return res.Processos[i].PID < res.Processos[j].PID })
	switch {
	case len(naColeta) == 0:
		avisos = append(avisos, "Memória RAM: a coleta não tem a lista de processos por /proc; a comparação para achar processo escondido não foi feita.")
	case len(ocultos) > maxOcultos:
		avisos = append(avisos, fmt.Sprintf("Memória RAM: %d processos antigos estão na memória e não na lista da coleta. São muitos para ser processo escondido: a coleta provavelmente rodou dentro de um contêiner ou de outro espaço de PIDs. Veja a coluna fora_da_lista do memoria_processos.csv.", len(ocultos)))
	default:
		for _, p := range ocultos {
			as = append(as, novo("lnx.memoria.processo_oculto", Alta, "evasao", "T1014",
				fmt.Sprintf("Processo na memória que a listagem não mostrou: %s (PID %d)", p.Nome, p.PID),
				"O processo está na lista de processos do kernel, dentro da imagem de memória, e não apareceu quando a coleta leu /proc. É o que acontece quando um rootkit esconde um processo das ferramentas do sistema. Também acontece, sem malícia, se o processo terminou no intervalo entre a captura da memória e a listagem.",
				"Trate a máquina como comprometida até prova em contrário: não confie nas ferramentas dela, isole-a e analise a imagem de memória com o Volatility (linux.pslist, linux.check_modules, linux.check_syscall).").
				com(arqRAM, strings.TrimSpace(fmt.Sprintf("PID %d pai %d uid %d %s executável %s linha de comando: %s", p.PID, p.PPID, p.UID, p.Nome, p.Executavel, p.LinhaDeComando))))
		}
	}
	res.despejar = despejoLinux(c)
	asFundo, avFundo := fundoLinux(c, k, ps, res, len(ocultos) > maxOcultos)
	return res, append(as, asFundo...), append(avisos, avFundo...)
}
