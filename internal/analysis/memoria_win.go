package analysis

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/memoria"
)

// Leitura da memória RAM do Windows (experimental): a lista de processos do
// kernel, a varredura atrás de processo tirado dessa lista e as regiões de
// memória de cada processo. Só roda quando há perfil de símbolos para o
// kernel daquela imagem (embutido, ou gerado com "pentefino simbolos" e
// passado em -simbolos); sem perfil, a análise avisa e não chuta.

const arqRAMWin = "memoria/ram.raw"

// idadeMinimaOcultoWin: o processo só conta como fora da listagem se já
// existia há este tempo quando o processo mais novo da imagem nasceu.
var idadeMinimaOcultoWin = 10 * time.Minute

// reJITWin: programas que geram código em tempo de execução ou que, como o
// antivírus da Microsoft, têm memória privada de escrita e execução no uso
// normal. reDLLJIT pega o mesmo pelo que o processo carrega (.NET, Java, motores
// de JavaScript).
var (
	reJITWin = regexp.MustCompile(`(?i)^(MsMpEng\.exe|NisSrv\.exe|MpDefenderCoreSe|java(w)?\.exe|node\.exe|chrome\.exe|msedge\.exe|msedgewebview2|firefox\.exe|brave\.exe|opera\.exe|Code\.exe|Teams\.exe|ms-teams\.exe|slack\.exe|dotnet\.exe|pwsh\.exe|python(w)?\.exe)`)
	reDLLJIT = regexp.MustCompile(`(?i)\\(clr|coreclr|clrjit|mscorwks|mscorjit|jvm|v8|libcef|chrome|msedge|xul|mozjs|jscript9|chakra(core)?|mpengine|libnode|electron)\.dll$`)
)

// minRegioesProcessoInteiro: um processo em execução tem pelo menos o
// executável, a ntdll, uma pilha, o PEB e um heap.
const minRegioesProcessoInteiro = 5

// processoInteiro diz se a estrutura achada pela varredura é a de um processo
// montado e em execução. O Windows põe o processo na lista de ativos no fim da
// criação e o tira no começo do encerramento: quem é pego nesses instantes
// está fora da lista, tem threads e ainda não tem hora de saída, mas quase
// não tem regiões de memória. Não é processo escondido.
func processoInteiro(p memoria.ProcessoWindows) bool {
	return len(p.Regioes) >= minRegioesProcessoInteiro
}

// ProcessoWindowsNaMemoria é um processo lido da imagem de memória do Windows.
type ProcessoWindowsNaMemoria struct {
	memoria.ProcessoWindows
	RegioesRWX  int  // regiões privadas com leitura, escrita e execução
	ForaDaLista bool // está na lista do kernel e não na que a coleta fez
}

// lerImagemWindows abre a imagem do WinPmem (bruta: a posição no arquivo é o
// endereço físico). Imagem no formato LiME também é aceita.
func lerImagemWindows(c *Coleta) (*memoria.Imagem, func(), error) {
	r, tam, fechar, err := c.AbrirAleatorio(arqRAMWin)
	if err != nil {
		return nil, nil, err
	}
	if img, err := memoria.AbrirLiME(r, tam); err == nil {
		return img, fechar, nil
	}
	img, err := memoria.AbrirBruta(r, tam)
	if err != nil {
		fechar()
		return nil, nil, err
	}
	return img, fechar, nil
}

func analisarMemoriaWindows(c *Coleta, pastaSimbolos string) (*ResumoMemoria, []Achado, []string) {
	if !c.Existe(arqRAMWin) {
		return nil, nil, nil
	}
	nao := func(motivo string, a ...any) (*ResumoMemoria, []Achado, []string) {
		return nil, nil, []string{"Memória RAM capturada, mas NÃO analisada: " + fmt.Sprintf(motivo, a...) + ". A imagem continua no pacote para análise com o Volatility."}
	}
	img, fechar, err := lerImagemWindows(c)
	if err != nil {
		return nao("%v", err)
	}
	defer fechar()
	// A imagem pode ter restos de outro kernel (o da instalação, por exemplo):
	// vale o primeiro que tiver perfil e for mesmo o kernel em execução.
	w, pf, semPerfil, erroAbrir := abrirKernelWindows(img, pastaSimbolos)
	switch {
	case pf == nil && len(semPerfil) > 0:
		// Havendo identificação sem perfil, o kernel em execução pode ser ela,
		// mesmo que outra, com perfil, não tenha servido.
		return nao("faltam os símbolos do kernel desta máquina (identificação %s). Na máquina de análise, com internet, rode \"pentefino simbolos -saida simbolos <pacote>\" e repita a análise com \"-simbolos simbolos\"", strings.Join(semPerfil[:min(len(semPerfil), 4)], ", "))
	case pf == nil:
		return nao("%v", erroAbrir)
	}
	ps, err := w.Processos(true)
	if err != nil && len(ps) == 0 {
		return nao("%v", err)
	}
	var avisos []string
	if err != nil {
		avisos = append(avisos, fmt.Sprintf("Memória RAM: a lista de processos foi lida só em parte (%d processos): %v.", len(ps), err))
	}
	fora, err := w.VarrerProcessos(ps, true)
	if err != nil {
		avisos = append(avisos, fmt.Sprintf("Memória RAM: a varredura atrás de processo fora da lista parou antes do fim: %v.", err))
	}
	res := &ResumoMemoria{Sistema: "windows", Kernel: "Windows, kernel com PDB " + pf.GUID, Total: len(ps), BytesNaImagem: img.Total()}

	naColeta := map[uint64]bool{}
	for _, l := range c.CSV("processos/processos.csv") {
		if pid, err := strconv.ParseUint(l["PID"], 10, 64); err == nil {
			naColeta[pid] = true
		}
	}
	var maisNovo time.Time
	for _, p := range ps {
		if p.Criacao.After(maisNovo) {
			maisNovo = p.Criacao
		}
	}
	var as []Achado
	var foraDaColeta, tirados []ProcessoWindowsNaMemoria
	rwx := 0
	descrever := func(p memoria.ProcessoWindows) string {
		return strings.TrimSpace(fmt.Sprintf("PID %d pai %d %s criado em %s, %d thread(s), executável %s linha de comando: %s",
			p.PID, p.PPID, p.Nome, p.Criacao.Format(time.RFC3339), p.Threads, p.Executavel, p.LinhaDeComando))
	}
	for _, p := range append(ps, fora...) {
		pm := ProcessoWindowsNaMemoria{ProcessoWindows: p}
		geraCodigo := reJITWin.MatchString(p.Nome)
		var primeira *memoria.RegiaoWindows
		for i, reg := range p.Regioes {
			if reg.Privada && reg.Protecao == "rwx" {
				if pm.RegioesRWX++; primeira == nil {
					primeira = &p.Regioes[i]
				}
			}
			geraCodigo = geraCodigo || reDLLJIT.MatchString(reg.Arquivo)
		}
		switch {
		case !p.NaLista && p.Saida.IsZero() && p.Threads > 0 && !processoInteiro(p):
			// nascendo ou terminando no instante da captura: fora da lista sem ter sido escondido
			res.Encerrados++
			pm.Avisos = append(pm.Avisos, "estrutura incompleta: o processo estava nascendo ou terminando quando a memória foi capturada")
		case !p.NaLista && p.Saida.IsZero() && p.Threads > 0:
			res.ForaDaLista++
			tirados = append(tirados, pm)
		case !p.NaLista:
			res.Encerrados++
		case len(naColeta) > 0 && !naColeta[p.PID] && p.Saida.IsZero() && maisNovo.Sub(p.Criacao) >= idadeMinimaOcultoWin:
			pm.ForaDaLista = true
			res.ForaDaColeta++
			foraDaColeta = append(foraDaColeta, pm)
		}
		if pm.RegioesRWX > 0 && p.Saida.IsZero() {
			res.ComRWX++
			if rwx++; rwx <= maxAchadosRWX {
				quem := fmt.Sprintf("%s (PID %d)", p.Nome, p.PID)
				sev, expl := Media, "O processo tem memória privada (do próprio processo, sem arquivo por trás) reservada com permissão de escrita e execução ao mesmo tempo. É onde fica código injetado por outro processo ou desempacotado em memória. Programas que geram código em tempo de execução também fazem isso; este não carrega nenhum dos motores conhecidos."
				if geraCodigo {
					sev, expl = Baixa, "O processo tem memória privada reservada com permissão de escrita e execução ao mesmo tempo. Neste programa isso é esperado: ele gera código em tempo de execução (.NET, Java, JavaScript) ou é o antivírus."
				}
				as = append(as, novo("win.memoria.regiao_rwx_privada", sev, "evasao", "T1055",
					"Memória privada com escrita e execução em "+quem, expl,
					"Confirme com o responsável pela máquina se o programa é esperado. Se não for, extraia a região da imagem de memória (Volatility, windows.malfind) e analise o conteúdo.").
					com(arqRAMWin, fmt.Sprintf("%x-%x rwx (privada, %d KiB); %d região(ões) assim no processo; executável: %s", primeira.Inicio, primeira.Fim, (primeira.Fim-primeira.Inicio)/1024, pm.RegioesRWX, p.Executavel)).chave(p.Nome))
			}
		}
		res.ProcessosWin = append(res.ProcessosWin, pm)
	}
	sort.SliceStable(res.ProcessosWin, func(i, j int) bool { return res.ProcessosWin[i].PID < res.ProcessosWin[j].PID })

	if len(tirados) > maxOcultos {
		avisos = append(avisos, fmt.Sprintf("Memória RAM: a varredura achou %d estruturas de processo ativo fora da lista do kernel. São muitas para ser processo escondido; o mais provável é erro de leitura desta versão do Windows. Veja a coluna na_lista_do_kernel do memoria_processos.csv e confirme com o Volatility (windows.psscan).", len(tirados)))
	} else {
		for _, p := range tirados {
			as = append(as, novo("win.memoria.processo_oculto", Alta, "evasao", "T1014",
				fmt.Sprintf("Processo ativo fora da lista de processos do kernel: %s (PID %d)", p.Nome, p.PID),
				"A varredura da memória física achou a estrutura de um processo que não terminou e ainda tem threads, mas que não está na lista de processos ativos do kernel. É o que um rootkit faz para esconder um processo de todas as ferramentas do sistema (remoção da lista, DKOM).",
				"Trate a máquina como comprometida até prova em contrário: não confie nas ferramentas dela, isole-a e analise a imagem de memória com o Volatility (windows.psscan, windows.pslist, windows.malfind).").
				com(arqRAMWin, descrever(p.ProcessoWindows)))
		}
	}
	switch {
	case len(naColeta) == 0:
		avisos = append(avisos, "Memória RAM: a coleta não tem a lista de processos (processos/processos.csv); a comparação entre a memória e a listagem não foi feita.")
	case len(foraDaColeta) > maxOcultos:
		avisos = append(avisos, fmt.Sprintf("Memória RAM: %d processos antigos estão na memória e não na lista da coleta. São muitos para ser processo escondido; veja a coluna fora_da_lista_da_coleta do memoria_processos.csv.", len(foraDaColeta)))
	default:
		for _, p := range foraDaColeta {
			as = append(as, novo("win.memoria.processo_fora_da_listagem", Alta, "evasao", "T1014",
				fmt.Sprintf("Processo na memória que a listagem não mostrou: %s (PID %d)", p.Nome, p.PID),
				"O processo está na lista de processos do kernel, dentro da imagem de memória, e não apareceu quando a coleta pediu a lista de processos ao Windows. É o que acontece quando algo intercepta as funções de listagem para esconder um processo. Também acontece, sem malícia, se o processo terminou no intervalo entre a captura da memória e a listagem.",
				"Compare com o tasklist da coleta. Se o processo não estiver lá também, trate a máquina como comprometida, isole-a e analise a imagem de memória com o Volatility (windows.pslist, windows.ssdt).").
				com(arqRAMWin, descrever(p.ProcessoWindows)))
		}
	}
	res.despejar = despejoWindows(c, pastaSimbolos)
	asFundo, avisosFundo := fundoWindows(c, w, ps, res)
	return res, append(as, asFundo...), append(avisos, avisosFundo...)
}

// imagemWindowsDe abre a imagem de memória do Windows de uma coleta (pasta ou
// .zip) ou de um arquivo de imagem solto.
func imagemWindowsDe(caminho string) (*memoria.Imagem, func(), error) {
	if st, err := os.Stat(caminho); err == nil && !st.IsDir() && !strings.HasSuffix(strings.ToLower(caminho), ".zip") {
		f, err := os.Open(caminho)
		if err != nil {
			return nil, nil, err
		}
		img, err := memoria.AbrirLiME(f, st.Size())
		if err != nil {
			if img, err = memoria.AbrirBruta(f, st.Size()); err != nil {
				f.Close()
				return nil, nil, err
			}
		}
		return img, func() { f.Close() }, nil
	}
	c, err := Abrir(caminho)
	if err != nil {
		return nil, nil, err
	}
	if !c.Existe(arqRAMWin) {
		c.Fechar()
		return nil, nil, fmt.Errorf("a coleta não tem imagem de memória do Windows (%s)", arqRAMWin)
	}
	img, fechar, err := lerImagemWindows(c)
	if err != nil {
		c.Fechar()
		return nil, nil, err
	}
	return img, func() { fechar(); c.Fechar() }, nil
}

// KernelDaMemoriaAbre diz se, com os perfis embutidos e os da pasta, o kernel
// em execução na imagem é localizado: é o que a análise vai conseguir fazer.
func KernelDaMemoriaAbre(caminho, pastaSimbolos string) bool {
	img, fechar, err := imagemWindowsDe(caminho)
	if err != nil {
		return false
	}
	defer fechar()
	w, _, _, _ := abrirKernelWindows(img, pastaSimbolos)
	return w != nil
}

// KernelsDaMemoria diz que kernels do Windows há na imagem de memória de uma
// coleta (pasta ou .zip) ou num arquivo de imagem solto: a identificação do
// PDB de cada um, a mais frequente primeiro. É o que "pentefino simbolos" usa
// para saber que PDB buscar.
func KernelsDaMemoria(caminho string) ([]string, error) {
	img, fechar, err := imagemWindowsDe(caminho)
	if err != nil {
		return nil, err
	}
	defer fechar()
	v, err := memoria.VarrerWindows(img)
	if err != nil {
		return nil, err
	}
	if len(v.Kernels) == 0 {
		return nil, errors.New("nenhuma identificação de kernel do Windows encontrada na imagem")
	}
	return v.Kernels, nil
}
