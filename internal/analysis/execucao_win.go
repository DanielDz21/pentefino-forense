package analysis

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/prefetch"
	"github.com/DanielDz21/pentefino-forense/internal/artefatos/registro"
	"github.com/DanielDz21/pentefino-forense/internal/artefatos/srum"
)

// Execucao é um vestígio de que um programa existiu ou foi executado,
// vindo de Prefetch, Amcache, Shimcache, BAM ou UserAssist.
type Execucao struct {
	Horario     time.Time `json:"horario_utc"`
	TipoHorario string    `json:"tipo_horario"`
	Fonte       string    `json:"fonte"`
	Programa    string    `json:"programa"`
	Caminho     string    `json:"caminho"`
	Execucoes   int       `json:"execucoes,omitempty"`
	Usuario     string    `json:"usuario,omitempty"`
	SHA1        string    `json:"sha1,omitempty"`
	Detalhe     string    `json:"detalhe,omitempty"`
	Arquivo     string    `json:"arquivo"`
}

// ArtefatosWindows reúne o que foi extraído do registro e do Prefetch.
type ArtefatosWindows struct {
	Execucoes    []Execucao                `json:"execucoes,omitempty"`
	USB          []registro.DispositivoUSB `json:"usb,omitempty"`
	Servicos     int                       `json:"servicos_lidos,omitempty"`
	Autoexec     []registro.Autoexec       `json:"autoexecucao,omitempty"`
	Hives        []string                  `json:"hives,omitempty"`
	Recentes     []ArquivoRecente          `json:"arquivos_recentes,omitempty"`
	USN          []ResumoUSN               `json:"diario_usn,omitempty"`
	Alcance      *AlcanceCifragem          `json:"alcance_cifragem,omitempty"`
	Rede         *UsoDeRede                `json:"uso_de_rede,omitempty"`
	AmostrasRede []srum.UsoRede            `json:"-"` // amostras do SRUM (uso_de_rede.csv)
	Mudancas     []MudancaArquivo          `json:"-"` // criações, exclusões e renomeações do diário USN (usn.csv)
}

func baseNome(p string) string {
	p = strings.TrimRight(p, `\/`)
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// carregarHive abre um hive da coleta com os logs .LOG1/.LOG2 que estiverem ao lado.
func carregarHive(c *Coleta, arq string) (*registro.Hive, error) {
	b := c.Ler(arq)
	if len(b) == 0 {
		return nil, fmt.Errorf("vazio ou ausente")
	}
	var logs [][]byte
	dir := path.Dir(arq)
	for _, e := range c.Manifest.Entries {
		if path.Dir(e.File) != dir {
			continue
		}
		n := strings.ToLower(path.Base(e.File))
		if n == strings.ToLower(path.Base(arq))+".log1" || n == strings.ToLower(path.Base(arq))+".log2" {
			logs = append(logs, c.Ler(e.File))
		}
	}
	return registro.Abrir(b, logs...)
}

// usuarioDoPerfil extrai o nome do perfil de um caminho .../Users/<nome>/...
func usuarioDoPerfil(arq string) string {
	ps := strings.Split(arq, "/")
	for i, p := range ps {
		if strings.EqualFold(p, "Users") && i+1 < len(ps) {
			return ps[i+1]
		}
	}
	return ""
}

// artefatosWindows interpreta Prefetch e hives da coleta.
func artefatosWindows(c *Coleta) (ArtefatosWindows, []Achado, []Evento, []string) {
	var res ArtefatosWindows
	var as []Achado
	var linha []Evento
	var avisos []string
	ev := func(t time.Time, fonte, tipo, desc, arq string) {
		if !t.IsZero() && t.Year() >= 2000 {
			linha = append(linha, Evento{Horario: t, Fonte: fonte, Tipo: tipo, Descricao: resumir(desc, 400), Arquivo: arq})
		}
	}
	var hSystem, hSoftware *registro.Hive
	var ntusers []struct {
		h       *registro.Hive
		usuario string
		arq     string
	}
	var amcaches []struct {
		h   *registro.Hive
		arq string
	}
	abrir := func(arq string) *registro.Hive {
		h, err := carregarHive(c, arq)
		if err != nil {
			avisos = append(avisos, fmt.Sprintf("Hive %s não pôde ser lido: %v", arq, err))
			return nil
		}
		st := "limpo"
		if h.Sujo {
			st = fmt.Sprintf("sujo, %d entrada(s) de log aplicada(s)", h.LogsUsados)
		}
		res.Hives = append(res.Hives, arq+" ("+st+")")
		return h
	}
	for _, e := range c.Manifest.Entries {
		arq := e.File
		if arq == "" || e.Status == "falha" {
			continue
		}
		nome := strings.ToLower(path.Base(arq))
		switch {
		case strings.HasSuffix(nome, ".pf"):
			pf, err := prefetch.Ler(c.Ler(arq))
			if err != nil {
				avisos = append(avisos, fmt.Sprintf("Prefetch %s ignorado: %v", arq, err))
				continue
			}
			cam := pf.Caminho()
			if cam == "" {
				cam = pf.Executavel
			}
			for i, t := range pf.UltimasExec {
				x := Execucao{Horario: t, TipoHorario: "execução", Fonte: "Prefetch", Programa: pf.Executavel, Caminho: cam,
					Execucoes: pf.Execucoes, Arquivo: arq}
				if i > 0 {
					x.Detalhe = fmt.Sprintf("execução anterior nº %d de até 8 registradas", i+1)
				}
				res.Execucoes = append(res.Execucoes, x)
				ev(t, "Prefetch", "execução", fmt.Sprintf("%s (%d execuções no total)", cam, pf.Execucoes), arq)
			}
		case arq == "registro/SYSTEM":
			hSystem = abrir(arq)
		case arq == "registro/SOFTWARE":
			hSoftware = abrir(arq)
		case nome == "amcache.hve":
			if h := abrir(arq); h != nil {
				amcaches = append(amcaches, struct {
					h   *registro.Hive
					arq string
				}{h, arq})
			}
		case nome == "ntuser.dat":
			if h := abrir(arq); h != nil {
				ntusers = append(ntusers, struct {
					h       *registro.Hive
					usuario string
					arq     string
				}{h, usuarioDoPerfil(arq), arq})
			}
		}
	}
	if hSystem != nil {
		if sc, err := registro.Shimcache(hSystem); err == nil {
			for _, s := range sc {
				det := fmt.Sprintf("posição %d no cache", s.Posicao)
				if s.Executado != "" {
					det += "; marcado como executado: " + s.Executado
				}
				res.Execucoes = append(res.Execucoes, Execucao{Horario: s.Modificado, TipoHorario: "modificação do arquivo",
					Fonte: "Shimcache", Programa: baseNome(s.Caminho), Caminho: s.Caminho, Detalhe: det, Arquivo: "registro/SYSTEM"})
			}
		} else {
			avisos = append(avisos, "Shimcache não lido: "+err.Error())
		}
		if bam, err := registro.BAM(hSystem); err == nil {
			for _, b := range bam {
				res.Execucoes = append(res.Execucoes, Execucao{Horario: b.Ultima, TipoHorario: "execução", Fonte: "BAM",
					Programa: baseNome(b.Caminho), Caminho: b.Caminho, Usuario: b.SID, Arquivo: "registro/SYSTEM"})
				ev(b.Ultima, "BAM", "execução", b.Caminho+" (usuário "+b.SID+")", "registro/SYSTEM")
			}
		}
		if usb, err := registro.USB(hSystem); err == nil {
			res.USB = usb
			for _, u := range usb {
				n := u.Nome
				if n == "" {
					n = u.Dispositivo
				}
				ev(u.Primeira, "USB", "primeira conexão de dispositivo USB", n+" (serial "+u.Serial+")", "registro/SYSTEM")
				ev(u.Ultima, "USB", "última conexão de dispositivo USB", n+" (serial "+u.Serial+")", "registro/SYSTEM")
				ev(u.Remocao, "USB", "remoção de dispositivo USB", n+" (serial "+u.Serial+")", "registro/SYSTEM")
			}
		}
		if svs, err := registro.Servicos(hSystem); err == nil {
			res.Servicos = len(svs)
			as = append(as, regrasServicosRegistro(c, svs)...)
		}
		res.Autoexec = append(res.Autoexec, registro.Autoexecucoes(hSystem, "SYSTEM")...)
	}
	if hSoftware != nil {
		res.Autoexec = append(res.Autoexec, registro.Autoexecucoes(hSoftware, "SOFTWARE")...)
	}
	for _, a := range amcaches {
		es, err := registro.Amcache(a.h)
		if err != nil {
			avisos = append(avisos, "Amcache não lido: "+err.Error())
		}
		for _, x := range es {
			if x.SistemaOp {
				continue // componentes do Windows só poluem a lista
			}
			det := strings.TrimSpace(strings.Join([]string{x.Editor, x.Produto, x.Versao}, " "))
			res.Execucoes = append(res.Execucoes, Execucao{Horario: x.Registrado, TipoHorario: "primeiro registro",
				Fonte: "Amcache", Programa: x.Nome, Caminho: x.Caminho, SHA1: x.SHA1, Detalhe: det, Arquivo: a.arq})
			ev(x.Registrado, "Amcache", "programa registrado", x.Caminho+" sha1 "+x.SHA1, a.arq)
		}
	}
	for _, u := range ntusers {
		if ua, err := registro.UserAssist(u.h); err == nil {
			for _, x := range ua {
				if x.Ultima.IsZero() && x.Execucoes == 0 {
					continue
				}
				res.Execucoes = append(res.Execucoes, Execucao{Horario: x.Ultima, TipoHorario: "execução", Fonte: "UserAssist",
					Programa: baseNome(x.Programa), Caminho: x.Programa, Execucoes: x.Execucoes, Usuario: u.usuario,
					Detalhe: "aberto pelo Explorer (" + x.Tipo + ")", Arquivo: u.arq})
				ev(x.Ultima, "UserAssist", "execução pelo usuário "+u.usuario, x.Programa, u.arq)
			}
		}
		for _, a := range registro.Autoexecucoes(u.h, "NTUSER") {
			a.Hive = "NTUSER (" + u.usuario + ")"
			res.Autoexec = append(res.Autoexec, a)
		}
	}
	sort.SliceStable(res.Execucoes, func(i, j int) bool { return res.Execucoes[i].Horario.After(res.Execucoes[j].Horario) })
	as = append(as, regrasExecucao(res.Execucoes)...)
	as = append(as, regrasAutoexecRegistro(c, res.Autoexec)...)
	asArq, linhaArq, avArq := artefatosArquivos(c, &res)
	as = append(as, asArq...)
	linha = append(linha, linhaArq...)
	avisos = append(avisos, avArq...)
	asRede, linhaRede, avRede := artefatosSRUM(c, &res)
	as = append(as, asRede...)
	linha = append(linha, linhaRede...)
	avisos = append(avisos, avRede...)
	return res, as, linha, avisos
}

// regrasExecucao aponta programas executados (ou registrados) a partir de
// pastas suspeitas ou com nome de ferramenta de ataque conhecida.
func regrasExecucao(xs []Execucao) []Achado {
	type grupo struct {
		x      Execucao
		fontes map[string]bool
		evid   []Evidencia
	}
	grupos := map[string]*grupo{}
	var ordem []string
	for _, x := range xs {
		if x.Fonte == "Shimcache" && !strings.Contains(x.Detalhe, "executado: sim") {
			continue // presença no Shimcache sem marca de execução é fraca demais
		}
		k := strings.ToLower(x.Caminho)
		g := grupos[k]
		if g == nil {
			g = &grupo{x: x, fontes: map[string]bool{}}
			grupos[k] = g
			ordem = append(ordem, k)
		}
		g.fontes[x.Fonte] = true
		if len(g.evid) < 8 {
			g.evid = append(g.evid, Evidencia{Arquivo: x.Arquivo, Trecho: fmt.Sprintf("%s: %s em %s (%s)%s",
				x.Fonte, x.Caminho, x.Horario.Format("2006-01-02 15:04:05Z"), x.TipoHorario, extra(x))})
		}
		if x.Horario.Before(g.x.Horario) && !x.Horario.IsZero() {
			g.x.Horario = x.Horario
		}
	}
	var as []Achado
	for _, k := range ordem {
		g := grupos[k]
		var fs []string
		for f := range g.fontes {
			fs = append(fs, f)
		}
		sort.Strings(fs)
		fontes := strings.Join(fs, ", ")
		if pp, ok := casar(padroesCmdWindows, g.x.Caminho); ok && pp.sev >= Media {
			a := novo("win.execucao.ferramenta", max(pp.sev, Alta), pp.categoria, pp.tecnica,
				"Execução de ferramenta associada a ataques: "+g.x.Programa,
				"Há vestígios ("+fontes+") de que este programa existiu ou rodou na máquina; o nome indica "+pp.motivo+".",
				"Confirme se o uso foi autorizado (equipe de TI, teste de intrusão). Se não foi, trate como incidente e procure o arquivo e o hash em outras máquinas.")
			a.Evidencias = g.evid
			as = append(as, a.em(g.x.Horario).chave("exec|"+k))
			continue
		}
		if reAtualizacaoMS.MatchString(strings.ToLower(baseNome(g.x.Caminho))) {
			continue // atualizações do Defender e do Windows extraídas em Temp
		}
		if caminhoSuspeitoWindows(g.x.Caminho) {
			a := novo("win.execucao.caminho", Media, "execucao", "T1204.002",
				"Programa executado a partir de pasta temporária ou de usuário: "+g.x.Programa,
				"Vestígios de execução ("+fontes+") mostram este programa rodando de uma pasta usada com frequência por malware e instaladores baixados da internet.",
				"Verifique a origem do arquivo (download, anexo, pendrive) e consulte o hash em serviços de reputação.")
			if len(g.fontes) >= 2 {
				a.Explicacao += " A execução aparece em mais de uma fonte, o que reforça o vestígio."
			}
			a.Evidencias = g.evid
			as = append(as, a.em(g.x.Horario).chave("exec|"+k))
		}
	}
	return as
}

func extra(x Execucao) string {
	var p []string
	if x.Execucoes > 0 {
		p = append(p, fmt.Sprintf("%d execuções", x.Execucoes))
	}
	if x.Usuario != "" {
		p = append(p, "usuário "+x.Usuario)
	}
	if x.SHA1 != "" {
		p = append(p, "sha1 "+x.SHA1)
	}
	if x.Detalhe != "" {
		p = append(p, x.Detalhe)
	}
	if len(p) == 0 {
		return ""
	}
	return "; " + strings.Join(p, "; ")
}

var reAtualizacaoMS = regexp.MustCompile(`^(mpsigstub|mpam-[0-9a-f]+|mpas-[a-z0-9-]+|am_delta(_patch)?[0-9._]*|am_base[0-9._]*|dismhost|mrt|windows-kb[0-9a-z-]+)\.exe$`)

var pacotesLSA = map[string]bool{
	"msv1_0": true, "kerberos": true, "schannel": true, "wdigest": true, "tspkg": true, "pku2u": true, "cloudap": true,
	"negoexts": true, "livessp": true, "scecli": true, "rassfm": true, `""`: true, "": true, "msoidssp": true, "wsauth": true,
}

// regrasAutoexecRegistro avalia pontos de autoexecução lidos dos hives.
func regrasAutoexecRegistro(c *Coleta, aes []registro.Autoexec) []Achado {
	semCSV := len(c.CSV("persistencia/run_keys.csv")) == 0
	var as []Achado
	for _, a := range aes {
		trecho := fmt.Sprintf("%s\\%s | %s = %s (chave modificada em %s)", a.Hive, a.Chave, a.Nome, a.Comando, a.Modificada.Format("2006-01-02 15:04:05Z"))
		arq := "registro/" + strings.SplitN(a.Hive, " ", 2)[0]
		ch := strings.ToLower(a.Chave)
		add := func(regra string, sev Severidade, tec, titulo, expl, rec string) {
			as = append(as, novo(regra, sev, "persistencia", tec, titulo, expl, rec).com(arq, trecho).em(a.Modificada).
				chave("reg|"+ch+"|"+strings.ToLower(a.Nome)))
		}
		switch {
		case strings.Contains(ch, "image file execution options"):
			if strings.EqualFold(a.Nome, "Debugger") {
				add("win.registro.ifeo", Alta, "T1546.012", "Depurador forçado (IFEO) para "+baseNome(a.Chave),
					"O valor Debugger em Image File Execution Options faz o Windows abrir outro programa sempre que este for executado. É usado para persistência e para sabotar ferramentas de segurança (ex.: sethc.exe para acesso na tela de logon).",
					"Confirme se o depurador é legítimo; caso contrário, remova o valor após preservar a evidência.")
			}
		case strings.Contains(ch, "silentprocessexit"):
			add("win.registro.silentprocessexit", Alta, "T1546.012", "Monitor de encerramento (SilentProcessExit) para "+baseNome(a.Chave),
				"MonitorProcess faz um programa rodar sempre que o processo monitorado é encerrado; técnica de persistência pouco comum em uso legítimo.",
				"Investigue o programa indicado e remova a configuração se não for legítima.")
		case strings.EqualFold(a.Nome, "AppInit_DLLs"):
			add("win.registro.appinit", Alta, "T1546.010", "DLL carregada em todo processo (AppInit_DLLs)",
				"AppInit_DLLs injeta as DLLs listadas em todo programa com interface gráfica. É um mecanismo antigo, hoje usado quase só por malware.",
				"Identifique e analise a DLL; remova a entrada se não for de um produto conhecido.")
		case strings.HasSuffix(ch, `\control\lsa`):
			for _, p := range strings.Split(a.Comando, ";") {
				p = strings.ToLower(strings.TrimSpace(p))
				if !pacotesLSA[p] {
					tec := "T1547.005"
					if strings.EqualFold(a.Nome, "Notification Packages") {
						tec = "T1556.002"
					}
					add("win.registro.lsa", Alta, tec, "Pacote não padrão registrado no LSA: "+p,
						"Pacotes de segurança, autenticação e notificação de senha do LSA rodam dentro do processo que guarda as credenciais; um pacote desconhecido pode capturar senhas em texto claro.",
						"Verifique a DLL "+p+".dll em System32 (assinatura, data, hash) e remova o registro se não pertencer a um produto conhecido.")
				}
			}
		case semCSV && strings.HasSuffix(ch, "winlogon"):
			v := strings.ToLower(strings.TrimSpace(a.Comando))
			if (strings.EqualFold(a.Nome, "Shell") && v != "explorer.exe") ||
				(strings.EqualFold(a.Nome, "Userinit") && !strings.HasPrefix(strings.TrimSuffix(v, ","), `c:\windows\system32\userinit.exe`)) {
				add("win.persistencia.winlogon", Critica, "T1547.004", "Valor de Winlogon alterado: "+a.Nome,
					"Os valores Shell e Userinit definem o que roda no logon de todo usuário. Alterá-los é uma forma de persistência discreta.",
					"Restaure o valor padrão e investigue o executável apontado.")
			}
		case semCSV && strings.EqualFold(a.Nome, "BootExecute"):
			if !reBootExecute.MatchString(a.Comando) {
				add("win.persistencia.bootexecute", Alta, "T1547.001", "BootExecute alterado",
					"O BootExecute roda programas antes do Windows terminar de carregar.", "Restaure para 'autocheck autochk *'.")
			}
		case semCSV && strings.Contains(ch, `currentversion\run`):
			if pp, ok := casar(padroesCmdWindows, a.Comando); ok {
				add("win.persistencia.run", max(pp.sev, Alta), "T1547.001", "Inicialização automática suspeita: "+a.Nome,
					"Esta entrada faz o Windows executar, a cada logon, "+pp.motivo+".", "Remova a entrada após preservar a evidência e analise o arquivo apontado.")
			} else if caminhoSuspeitoWindows(a.Comando) {
				add("win.persistencia.run", Alta, "T1547.001", "Inicialização automática suspeita: "+a.Nome,
					"Esta entrada faz o Windows executar, a cada logon, um programa em pasta temporária ou de usuário.",
					"Remova a entrada após preservar a evidência e analise o arquivo apontado.")
			}
		}
	}
	return as
}

// regrasServicosRegistro avalia serviços lidos do hive SYSTEM: DLL de
// serviço fora do sistema sempre, e o restante só se a coleta não tiver a
// lista de serviços obtida do Windows em execução.
func regrasServicosRegistro(c *Coleta, svs []registro.Servico) []Achado {
	semCSV := len(c.CSV("persistencia/servicos.csv")) == 0
	var as []Achado
	for _, s := range svs {
		trecho := fmt.Sprintf("%s (%s) início %s, %s | ImagePath=%s ServiceDll=%s | chave modificada em %s",
			s.Nome, s.Exibicao, s.Inicio, s.Tipo, s.Caminho, s.DLL, s.Modificada.Format("2006-01-02 15:04:05Z"))
		k := "svc|" + strings.ToLower(s.Nome)
		if s.DLL != "" && caminhoSuspeitoWindows(s.DLL) {
			as = append(as, novo("win.registro.servicedll", Alta, "persistencia", "T1543.003",
				"Serviço carrega DLL de pasta suspeita: "+s.Nome,
				"A DLL do serviço (ServiceDll) fica numa pasta temporária ou de usuário; serviços legítimos usam System32 ou Program Files.",
				"Analise a DLL e o momento de criação do serviço (horário da chave).").com("registro/SYSTEM", trecho).em(s.Modificada).chave(k))
		}
		if !semCSV || s.Tipo == "driver" {
			continue
		}
		if pp, ok := casar(padroesCmdWindows, s.Caminho); ok {
			as = append(as, novo("win.persistencia.servico_comando", max(pp.sev, Alta), "persistencia", "T1543.003",
				"Serviço com comando suspeito: "+s.Nome, "O serviço executa "+pp.motivo+".",
				"Desative o serviço após preservar a evidência e investigue quem o criou (evento 7045).").com("registro/SYSTEM", trecho).em(s.Modificada).chave(k))
		} else if caminhoSuspeitoWindows(s.Caminho) {
			as = append(as, novo("win.persistencia.servico_caminho", Alta, "persistencia", "T1543.003",
				"Serviço executado de pasta suspeita: "+s.Nome, "O executável do serviço fica numa pasta temporária ou de usuário.",
				"Analise o executável e desative o serviço se não for legítimo.").com("registro/SYSTEM", trecho).em(s.Modificada).chave(k))
		}
	}
	return as
}
