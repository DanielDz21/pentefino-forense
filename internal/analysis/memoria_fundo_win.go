package analysis

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/memoria"
)

// Leitura mais funda da memória do Windows: módulos do kernel (o kernel, a
// HAL e os drivers), comparados com a varredura da memória física e com a
// relação que a coleta pediu ao Windows, e o conteúdo das regiões injetadas.

const arqModulosWin = "sistema/modulos_kernel.csv"

// ModuloWindowsNaMemoria é um módulo do kernel lido da imagem de memória.
type ModuloWindowsNaMemoria struct {
	memoria.ModuloWindows
	ForaDaColeta bool // está na lista do kernel e não na relação que a coleta fez
}

// geraCodigoWin diz se o processo é dos que têm memória privada de escrita e
// execução no uso normal (.NET, Java, navegadores, antivírus).
func geraCodigoWin(p memoria.ProcessoWindows) bool {
	if reJITWin.MatchString(p.Nome) {
		return true
	}
	for _, reg := range p.Regioes {
		if reDLLJIT.MatchString(reg.Arquivo) {
			return true
		}
	}
	return false
}

func fundoWindows(c *Coleta, w *memoria.Windows, ps []memoria.ProcessoWindows, res *ResumoMemoria) ([]Achado, []string) {
	var as []Achado
	var avisos []string

	ms, err := w.Modulos()
	if err != nil && len(ms) == 0 {
		avisos = append(avisos, "Memória RAM: os módulos do kernel não foram lidos: "+err.Error()+".")
	} else if err != nil {
		avisos = append(avisos, fmt.Sprintf("Memória RAM: os módulos do kernel foram lidos só em parte (%d): %v.", len(ms), err))
	}
	res.TotalModulos = len(ms)
	if len(ms) > 0 {
		// A relação da coleta traz o caminho do arquivo; o registro do kernel
		// tem também um nome próprio, que pode ser outro (kdcom.dll para o
		// arquivo kd.dll). Vale qualquer um dos dois.
		naColeta := map[string]bool{}
		for _, l := range c.CSV(arqModulosWin) {
			naColeta[strings.ToLower(l["nome"])] = true
		}
		listado := func(m memoria.ModuloWindows) bool {
			return naColeta[strings.ToLower(m.Nome)] || naColeta[strings.ToLower(m.Caminho[strings.LastIndexAny(m.Caminho, `\/`)+1:])]
		}
		var foraDaColeta []memoria.ModuloWindows
		for _, m := range ms {
			mm := ModuloWindowsNaMemoria{ModuloWindows: m}
			// O driver do WinPmem é carregado pela própria captura da memória e
			// descarregado antes de a coleta pedir a relação.
			if len(naColeta) >= 10 && !listado(m) && !strings.Contains(strings.ToLower(m.Nome), "pmem") {
				mm.ForaDaColeta = true
				foraDaColeta = append(foraDaColeta, m)
			}
			res.ModulosWin = append(res.ModulosWin, mm)
		}
		res.ModulosForaDaColeta = len(foraDaColeta)
		switch {
		case len(naColeta) == 0 && c.Existe(arqModulosWin):
			avisos = append(avisos, "Memória RAM: a relação de módulos do kernel da coleta ("+arqModulosWin+") veio vazia; a comparação com a memória não foi feita.")
		case len(foraDaColeta) > maxOcultos:
			avisos = append(avisos, fmt.Sprintf("Memória RAM: %d módulos do kernel estão na memória e não na relação da coleta. São muitos para ser módulo escondido: a relação e a imagem provavelmente não são do mesmo momento. Veja o memoria_modulos.csv.", len(foraDaColeta)))
		default:
			for _, m := range foraDaColeta {
				as = append(as, novo("win.memoria.modulo_fora_da_listagem", Alta, "evasao", "T1014",
					"Módulo do kernel na memória que a coleta não listou: "+m.Nome,
					"O módulo está na lista de módulos carregados do kernel, dentro da imagem de memória, e não apareceu quando a coleta pediu ao Windows a relação de módulos. É o que acontece quando algo intercepta essa consulta para esconder um driver. Também acontece, sem malícia, se o driver foi descarregado no intervalo entre a captura da memória e a consulta.",
					"Veja de quem é o arquivo do driver (assinatura, data, pasta) e se há serviço correspondente no registro. Sem explicação, trate como rootkit: isole a máquina e analise a imagem de memória com o Volatility (windows.modules, windows.driverscan).").
					com(arqRAMWin, fmt.Sprintf("%s base %#x, %d bytes, caminho %s", m.Nome, m.Base, m.Tamanho, m.Caminho)).chave(strings.ToLower(m.Nome)))
			}
		}
		fora, err := w.VarrerModulos(ms)
		if err != nil {
			avisos = append(avisos, fmt.Sprintf("Memória RAM: a varredura atrás de módulo do kernel fora da lista parou antes do fim: %v.", err))
		}
		var escondidos []memoria.ModuloWindows
		for _, m := range fora {
			res.ModulosWin = append(res.ModulosWin, ModuloWindowsNaMemoria{ModuloWindows: m})
			if m.Escondido() {
				escondidos = append(escondidos, m)
			}
		}
		res.ModulosEscondidos = len(escondidos)
		if len(escondidos) > maxOcultos {
			avisos = append(avisos, fmt.Sprintf("Memória RAM: a varredura achou %d registros de módulo do kernel carregado fora da lista. São muitos para ser módulo escondido; o mais provável é erro de leitura desta versão do Windows. Veja o memoria_modulos.csv e confirme com o Volatility (windows.modscan).", len(escondidos)))
		} else {
			for _, m := range escondidos {
				as = append(as, novo("win.memoria.modulo_escondido", Critica, "evasao", "T1014",
					"Módulo do kernel escondido: "+m.Nome,
					"A varredura da memória física achou o registro de um módulo do kernel que continua carregado (o executável está no endereço que o registro diz), mas que não está na lista de módulos carregados, a que o Windows percorre quando alguém pede a relação de drivers. Um módulo só sai dessa lista se for tirado de lá, e é isso que um rootkit de kernel faz para não ser visto.",
					"Trate a máquina como comprometida no nível do kernel: nada do que ela informa sobre si mesma é confiável. Isole-a, preserve a imagem de memória e o disco, e reinstale o sistema depois da análise. Confirme com o Volatility (windows.modscan comparado com windows.modules).").
					com(arqRAMWin, fmt.Sprintf("%s base %#x, %d bytes, caminho %s", m.Nome, m.Base, m.Tamanho, m.Caminho)).chave(strings.ToLower(m.Nome)))
			}
		}
		sort.SliceStable(res.ModulosWin, func(i, j int) bool { return res.ModulosWin[i].Base < res.ModulosWin[j].Base })
	}

	// Conteúdo das regiões privadas de escrita e execução dos programas que
	// não costumam gerar código.
	total := 0
	for _, p := range ps {
		if !p.Saida.IsZero() || geraCodigoWin(p) {
			continue
		}
		for _, r := range p.Regioes {
			if !r.Privada || r.Protecao != "rwx" || len(res.Regioes) >= maxNumRegioes || total >= maxRegioesExtraidas {
				continue
			}
			b, paginas := w.LerRegiao(p, r, maxRegiaoExtraida)
			if paginas == 0 {
				continue
			}
			total += len(b)
			res.Regioes = append(res.Regioes, novaRegiao(int(p.PID), p.Nome, r.Inicio, r.Fim, "rwx", "win.memoria.regiao_rwx_privada", "memória privada com escrita e execução", b, paginas, uint64(len(b)) < r.Fim-r.Inicio))
		}
	}
	sort.SliceStable(res.Regioes, func(i, j int) bool { return res.Regioes[i].PID < res.Regioes[j].PID })
	return as, avisos
}

// abrirKernelWindows varre a imagem e abre o primeiro kernel que tiver perfil
// e for mesmo o que estava em execução. A imagem pode ter restos de outro
// kernel (o da instalação, ou um arquivo de kernel lido do disco), às vezes
// em mais lugares que o verdadeiro; semPerfil são as identificações achadas
// para as quais não há perfil.
func abrirKernelWindows(img *memoria.Imagem, pastaSimbolos string) (w *memoria.Windows, pf *memoria.PerfilWindows, semPerfil []string, err error) {
	v, err := memoria.VarrerWindows(img)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(v.Kernels) == 0 {
		return nil, nil, nil, errors.New("a identificação do kernel do Windows não foi encontrada na imagem (imagem incompleta ou em formato que não é o bruto do WinPmem)")
	}
	var erroAbrir error
	for _, id := range v.Kernels {
		p, err := memoria.BuscarPerfilWindows(id, pastaSimbolos)
		if err != nil {
			semPerfil = append(semPerfil, id)
			continue
		}
		w, err := memoria.AbrirWindows(img, v, p)
		if err == nil {
			return w, p, semPerfil, nil
		}
		erroAbrir = err
	}
	return nil, nil, semPerfil, erroAbrir
}

// despejoWindows abre de novo a imagem da coleta e grava as regiões privadas
// e as executáveis de cada processo, para o YARA.
func despejoWindows(c *Coleta, pastaSimbolos string) despejador {
	return func(dir string) (map[string]string, bool, error) {
		img, fechar, err := lerImagemWindows(c)
		if err != nil {
			return nil, false, err
		}
		defer fechar()
		w, _, _, err := abrirKernelWindows(img, pastaSimbolos)
		if w == nil {
			return nil, false, fmt.Errorf("kernel não localizado: %v", err)
		}
		ps, _ := w.Processos(true)
		descr := map[string]string{}
		vistos := map[[32]byte]bool{}
		total := 0
		for _, p := range ps {
			doProcesso := 0
			for _, reg := range p.Regioes {
				if !p.Saida.IsZero() || !(reg.Privada || strings.Contains(reg.Protecao, "x")) || doProcesso >= maxDespejoProcesso || total >= maxDespejoTotal {
					continue
				}
				b, paginas := w.LerRegiao(p, reg, maxDespejoRegiao)
				if paginas == 0 {
					continue
				}
				n := gravarDespejo(dir, descr, vistos, int(p.PID), p.Nome, reg.Inicio, reg.Fim, reg.Protecao, reg.Arquivo, semZerosNoFim(b))
				doProcesso, total = doProcesso+n, total+n
			}
		}
		return descr, total >= maxDespejoTotal, nil
	}
}
