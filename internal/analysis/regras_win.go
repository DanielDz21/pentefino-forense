package analysis

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	reBootExecute   = regexp.MustCompile(`(?i)^autocheck autochk( /[a-z]+(:[^ ]+)?)* \*$`)
	reOffice        = regexp.MustCompile(`^(winword|excel|powerpnt|outlook|onenote|mspub|acrord32|wordpad)\.exe$`)
	reInterpretador = regexp.MustCompile(`^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)\.exe$`)
)

type processoWin struct{ pid, ppid, nome, caminho, hash, cmd, inicio string }

func processosWindows(c *Coleta) map[string]processoWin {
	out := map[string]processoWin{}
	for _, r := range c.CSV("processos/processos.csv") {
		out[r["PID"]] = processoWin{r["PID"], r["PPID"], r["Nome"], r["Caminho"], r["SHA256"], r["LinhaDeComando"], r["Inicio"]}
	}
	return out
}

func regrasWindows(c *Coleta) []Achado {
	var as []Achado
	procs := processosWindows(c)

	// Processos: caminho e linha de comando.
	pids := make([]string, 0, len(procs))
	for pid := range procs {
		pids = append(pids, pid)
	}
	sort.Slice(pids, func(i, j int) bool { a, _ := strconv.Atoi(pids[i]); b, _ := strconv.Atoi(pids[j]); return a < b })
	doColetor := processosDoColetor(procs, c.Manifest.ToolSHA256)
	for _, pid := range pids {
		pr := procs[pid]
		if doColetor[pid] {
			continue // o próprio coletor e o que ele mesmo abriu para coletar
		}
		trecho := fmt.Sprintf("PID %s (pai %s) %s | %s", pr.pid, pr.ppid, pr.caminho, resumir(pr.cmd, 400))
		if pp, ok := casar(padroesCmdWindows, pr.cmd); ok {
			as = append(as, novo("win.processo.comando", pp.sev, pp.categoria, pp.tecnica,
				"Processo com linha de comando suspeita: "+pr.nome,
				"A linha de comando indica "+pp.motivo+".",
				"Identifique o usuário e o processo pai, isole a máquina se a execução não for legítima e preserve a memória antes de encerrar o processo.").
				com("processos/processos.csv", trecho).em(tempo(pr.inicio)).chave("proccmd|"+strings.ToLower(pr.caminho)+"|"+pr.cmd))
		}
		if pr.caminho != "" && caminhoSuspeitoWindows(pr.caminho) {
			as = append(as, novo("win.processo.caminho", Alta, "execucao", "T1074.001",
				"Processo em execução a partir de pasta temporária ou de usuário: "+pr.nome,
				"Programas legítimos raramente rodam de pastas como Temp, Public ou Downloads, que são usadas por malware para se instalar sem privilégio.",
				"Envie o hash do executável para análise (ex.: VirusTotal) e verifique como ele chegou à máquina.").
				com("processos/processos.csv", trecho).em(tempo(pr.inicio)).chave("proc|"+strings.ToLower(pr.caminho)).arq(pr.caminho))
		}
		// Processos do Office ou navegador abrindo shell.
		if pai, ok := procs[pr.ppid]; ok {
			pn, fn := strings.ToLower(pai.nome), strings.ToLower(pr.nome)
			if reOffice.MatchString(pn) && reInterpretador.MatchString(fn) {
				as = append(as, novo("win.processo.office_shell", Critica, "execucao", "T1059.001",
					fmt.Sprintf("Documento do Office abriu um interpretador: %s → %s", pai.nome, pr.nome),
					"Esse encadeamento é a assinatura clássica de documento malicioso (macro ou exploit) executando código.",
					"Isole a máquina, identifique o documento aberto e procure o mesmo anexo em outras caixas de e-mail.").
					com("processos/processos.csv", trecho).em(tempo(pr.inicio)))
			}
		}
	}

	// Rede: conexões e portas por processo.
	for _, l := range c.Linhas("rede/netstat_ano.txt") {
		f := strings.Fields(l)
		if len(f) < 4 || (f[0] != "TCP" && f[0] != "UDP") {
			continue
		}
		pid := f[len(f)-1]
		pr, ok := procs[pid]
		if !ok || !caminhoSuspeitoWindows(pr.caminho) {
			continue
		}
		local, remoto := f[1], f[2]
		host := remoto[:max(0, strings.LastIndex(remoto, ":"))]
		if ipPublico(host) {
			as = append(as, novo("win.rede.conexao_suspeita", Alta, "rede", "T1071",
				"Processo de pasta suspeita conectado à internet: "+pr.nome,
				"Um programa rodando de pasta temporária ou de usuário mantém conexão com um endereço externo, o que é típico de comunicação com servidor de comando e controle (C2).",
				"Bloqueie o endereço remoto no firewall de borda, verifique se outras máquinas falam com ele e isole o equipamento.").
				com("rede/netstat_ano.txt", strings.TrimSpace(l)+" | "+pr.caminho))
		} else if strings.HasSuffix(remoto, ":0") || remoto == "*:*" {
			as = append(as, novo("win.rede.escuta_suspeita", Alta, "rede", "T1571",
				"Processo de pasta suspeita aguardando conexões na porta "+local,
				"Um programa fora das pastas do sistema abriu uma porta de escuta, comportamento de backdoor.",
				"Confirme a finalidade do programa; se não for conhecido, isole a máquina e bloqueie a porta.").
				com("rede/netstat_ano.txt", strings.TrimSpace(l)+" | "+pr.caminho).chave("porta|"+local+"|"+strings.ToLower(pr.caminho)))
		}
	}

	// Chaves Run e Winlogon.
	for _, r := range c.CSV("persistencia/run_keys.csv") {
		chave, valor, dados := r["Chave"], r["Valor"], r["Dados"]
		if strings.HasSuffix(strings.ToLower(chave), "session manager") && !strings.EqualFold(valor, "BootExecute") {
			continue
		}
		if strings.HasSuffix(strings.ToLower(chave), "winlogon") {
			v := strings.ToLower(strings.TrimSpace(dados))
			if (strings.EqualFold(valor, "Shell") && v != "explorer.exe") ||
				(strings.EqualFold(valor, "Userinit") && !strings.HasPrefix(strings.TrimSuffix(v, ","), `c:\windows\system32\userinit.exe`)) {
				as = append(as, novo("win.persistencia.winlogon", Critica, "persistencia", "T1547.004",
					"Valor de Winlogon alterado: "+valor,
					"Os valores Shell e Userinit definem o que roda no logon de todo usuário. Alterá-los é uma forma de persistência discreta.",
					"Restaure o valor padrão e investigue o executável apontado.").
					com("persistencia/run_keys.csv", chave+" | "+valor+" = "+dados).chave("run|"+chave+"|"+valor))
			}
			continue
		}
		if strings.EqualFold(valor, "BootExecute") {
			if !reBootExecute.MatchString(strings.TrimSpace(dados)) {
				as = append(as, novo("win.persistencia.bootexecute", Alta, "persistencia", "T1547.001",
					"BootExecute alterado", "O BootExecute roda programas antes do Windows terminar de carregar.", "Restaure para 'autocheck autochk *'.").
					com("persistencia/run_keys.csv", dados))
			}
			continue
		}
		sev, motivo := Info, ""
		if pp, ok := casar(padroesCmdWindows, dados); ok {
			sev, motivo = max(pp.sev, Alta), pp.motivo
		} else if caminhoSuspeitoWindows(dados) {
			sev, motivo = Alta, "um programa em pasta temporária ou de usuário"
		}
		if sev >= Alta {
			as = append(as, novo("win.persistencia.run", sev, "persistencia", "T1547.001",
				"Inicialização automática suspeita: "+valor,
				"Esta entrada faz o Windows executar, a cada logon, "+motivo+".",
				"Remova a entrada após preservar a evidência e analise o arquivo apontado.").
				com("persistencia/run_keys.csv", chave+" | "+valor+" = "+dados).chave("run|"+chave+"|"+valor))
		}
	}

	// Serviços.
	for _, r := range c.CSV("persistencia/servicos.csv") {
		pathName := r["PathName"]
		if pathName == "" {
			continue
		}
		trecho := r["Name"] + " (" + r["DisplayName"] + ") | " + r["StartMode"] + " | " + r["State"] + " | " + pathName
		if pp, ok := casar(padroesCmdWindows, pathName); ok {
			as = append(as, novo("win.persistencia.servico_comando", max(pp.sev, Alta), "persistencia", "T1543.003",
				"Serviço executa comando suspeito: "+r["Name"],
				"O binário do serviço indica "+pp.motivo+". Serviços rodam como SYSTEM e sobrevivem a reinicializações.",
				"Pare e desabilite o serviço após preservar a evidência; investigue quem o criou (evento 7045).").
				com("persistencia/servicos.csv", trecho).chave("svc|"+strings.ToLower(r["Name"])))
		} else if caminhoSuspeitoWindows(pathName) {
			as = append(as, novo("win.persistencia.servico_caminho", Alta, "persistencia", "T1543.003",
				"Serviço com executável em pasta de usuário ou temporária: "+r["Name"],
				"Serviços legítimos ficam em pastas protegidas (Windows, Program Files). Um serviço apontando para pasta gravável é forte indício de persistência maliciosa.",
				"Desabilite o serviço, preserve e analise o executável.").
				com("persistencia/servicos.csv", trecho).chave("svc|"+strings.ToLower(r["Name"])))
		} else if !caminhoSistemaWindows(pathName) {
			as = append(as, novo("win.persistencia.servico_fora", Baixa, "persistencia", "T1543.003",
				"Serviço fora das pastas do sistema: "+r["Name"],
				"O executável do serviço não está em Windows nem em Program Files. Pode ser software legítimo instalado em local incomum.",
				"Confirme com o inventário de software se o serviço é esperado.").
				com("persistencia/servicos.csv", trecho).chave("svc|"+strings.ToLower(r["Name"])))
		}
	}

	// Tarefas agendadas.
	for _, r := range c.CSV("persistencia/tarefas_detalhe.csv") {
		acoes := r["Acoes"]
		nome := r["Caminho"] + r["Nome"]
		trecho := nome + " | " + r["Estado"] + " | usuário " + r["UsuarioExecucao"] + " | " + acoes
		if pp, ok := casar(padroesCmdWindows, acoes); ok {
			as = append(as, novo("win.persistencia.tarefa_comando", max(pp.sev, Alta), "persistencia", "T1053.005",
				"Tarefa agendada com comando suspeito: "+nome,
				"A ação da tarefa indica "+pp.motivo+".",
				"Desabilite a tarefa após preservar a evidência e verifique o evento 4698 (criação de tarefa).").
				com("persistencia/tarefas_detalhe.csv", trecho).em(tempo(r["UltimaExecucao"])).chave("task|"+strings.ToLower(nome)))
		} else if caminhoSuspeitoWindows(acoes) {
			as = append(as, novo("win.persistencia.tarefa_caminho", Alta, "persistencia", "T1053.005",
				"Tarefa agendada executa arquivo de pasta suspeita: "+nome,
				"A tarefa roda um programa em pasta temporária ou de usuário, padrão comum de persistência.",
				"Desabilite a tarefa e analise o arquivo executado.").
				com("persistencia/tarefas_detalhe.csv", trecho).em(tempo(r["UltimaExecucao"])).chave("task|"+strings.ToLower(nome)))
		}
	}

	// WMI.
	wmi := c.Texto("persistencia/wmi_subscriptions.txt")
	if i := strings.Index(wmi, "===== __EventConsumer"); i >= 0 {
		bloco := wmi[i:]
		if j := strings.Index(bloco, "===== __FilterToConsumerBinding"); j > 0 {
			bloco = bloco[:j]
		}
		for _, cons := range strings.Split(bloco, "\n\n") {
			if !regexp.MustCompile(`(?im)^(CommandLineTemplate|ScriptText|ScriptFileName)\s*:\s*\S`).MatchString(cons) {
				continue
			}
			if strings.Contains(cons, "SCM Event Log Consumer") {
				continue
			}
			nome := regexp.MustCompile(`(?m)^Name\s*:\s*(.*)$`).FindStringSubmatch(cons)
			n := ""
			if len(nome) > 1 {
				n = strings.TrimSpace(nome[1])
			}
			as = append(as, novo("win.persistencia.wmi", Alta, "persistencia", "T1546.003",
				"Assinatura de evento WMI executa comando: "+n,
				"Consumidores WMI que executam comandos são uma forma de persistência sem arquivo, pouco visível nas ferramentas comuns.",
				"Remova o filtro, o consumidor e o vínculo após preservar a evidência.").
				com("persistencia/wmi_subscriptions.txt", resumir(cons, 500)).chave("wmi|"+strings.ToLower(n)))
		}
	}

	// Defender.
	def := c.Texto("sistema/defender.txt")
	if m := regexp.MustCompile(`(?m)^(ExclusionPath|ExclusionProcess|ExclusionExtension)\s*:\s*\{(.+)\}`).FindAllStringSubmatch(def, -1); len(m) > 0 {
		for _, x := range m {
			if strings.TrimSpace(x[2]) == "" || strings.Contains(x[2], "N/A: Must be") {
				continue
			}
			as = append(as, novo("win.evasao.defender_exclusao", Media, "evasao", "T1562.001",
				"Exclusão configurada no Microsoft Defender ("+x[1]+")",
				"Arquivos nas exclusões não são analisados pelo antivírus. Atacantes costumam criar exclusões antes de instalar malware.",
				"Confirme se a exclusão é documentada; se não for, remova-a e varra o caminho excluído.").
				com("sistema/defender.txt", x[0]).chave("defexcl|"+strings.ToLower(x[2])))
		}
	}
	if regexp.MustCompile(`(?m)^RealTimeProtectionEnabled\s*:\s*False`).MatchString(def) {
		as = append(as, novo("win.evasao.defender_desligado", Alta, "evasao", "T1562.001",
			"Proteção em tempo real do Defender desligada",
			"Sem a proteção em tempo real, arquivos maliciosos podem ser gravados e executados sem bloqueio.",
			"Reative a proteção e investigue quando e por quem foi desligada (evento 5001).").com("sistema/defender.txt", "RealTimeProtectionEnabled : False"))
	}
	if i := strings.Index(def, "===== Deteccoes ====="); i >= 0 {
		for _, bloco := range strings.Split(def[i:], "\n\n") {
			if strings.Contains(bloco, "ThreatID") {
				as = append(as, novo("win.defender.deteccao", Alta, "malware", "",
					"Microsoft Defender registrou detecção de ameaça",
					"O antivírus detectou uma ameaça nesta máquina. Verifique se ela foi removida ou apenas detectada.",
					"Confira o resultado da ação (evento 1116/1117) e procure a mesma ameaça em outros equipamentos.").
					com("sistema/defender.txt", resumir(bloco, 500)))
			}
		}
	}

	// Pastas temporárias e públicas: executáveis e scripts.
	var lista []string
	for _, r := range c.CSV("arquivos/temporarios.csv") {
		if extExecutavelWindows.MatchString(r["caminho"]) && !c.ehOColetor(r["sha256"]) {
			lista = append(lista, r["mtime_utc"]+"  "+r["caminho"]+"  "+r["sha256"])
		}
	}
	if len(lista) > 0 {
		a := novo("win.arquivos.executaveis_temp", Media, "execucao", "T1074.001",
			fmt.Sprintf("%d executável(is) ou script(s) em pastas temporárias e públicas", len(lista)),
			"Instaladores legítimos usam a pasta Temp, mas ela também é o lugar preferido para deixar ferramentas de ataque. Veja principalmente arquivos recentes e sem origem conhecida.",
			"Ordene por data, compare os hashes com inteligência de ameaças e remova o que não tiver origem conhecida.")
		sort.Sort(sort.Reverse(sort.StringSlice(lista)))
		for i, l := range lista {
			if i == 15 {
				a = a.com("arquivos/temporarios.csv", fmt.Sprintf("... e mais %d", len(lista)-15))
				break
			}
			a = a.com("arquivos/temporarios.csv", l)
		}
		as = append(as, a)
	}

	// Pasta Inicializar.
	for _, f := range c.Arquivos("arquivos/*") {
		lf := strings.ToLower(f)
		if strings.Contains(lf, "start menu/programs/startup/") && !strings.HasSuffix(lf, "desktop.ini") {
			e, _ := c.Entrada(f)
			as = append(as, novo("win.persistencia.startup", Media, "persistencia", "T1547.001",
				"Arquivo na pasta Inicializar: "+f[strings.LastIndex(f, "/")+1:],
				"Tudo o que está na pasta Inicializar é executado no logon do usuário.",
				"Confirme se o atalho ou arquivo é esperado.").com(f, e.Source).em(e.SourceMTime).chave("startup|"+lf).arq(e.Source))
		}
	}

	as = append(as, regrasEventosWindows(c)...)
	as = append(as, regrasPSCodificado(c)...)
	return as
}

// processosDoColetor devolve os PIDs do coletor (pelo hash do executável) e
// dos processos que descendem dele: o PowerShell que a coleta abre para listar
// processos aparece na própria lista, com comando codificado, e não é achado.
func processosDoColetor(procs map[string]processoWin, hashDoColetor string) map[string]bool {
	seus := map[string]bool{}
	if hashDoColetor == "" {
		return seus
	}
	for pid, p := range procs {
		if p.hash != "" && strings.EqualFold(p.hash, hashDoColetor) {
			seus[pid] = true
		}
	}
	for mudou := len(seus) > 0; mudou; {
		mudou = false
		for pid, p := range procs {
			if !seus[pid] && seus[p.ppid] && pid != p.ppid {
				seus[pid], mudou = true, true
			}
		}
	}
	return seus
}

// janelaDaInstalacao é o tempo, antes e depois da data de instalação do
// Windows, em que conta criada, inclusão em grupo e serviço instalado são obra
// do próprio instalador. Passa disso, voltam a ser achado.
const janelaDaInstalacao = time.Hour

// instalacaoDoWindows lê a data de instalação que a coleta gravou
// (sistema/instalacao.txt). Zero se a coleta não tem o arquivo.
func instalacaoDoWindows(c *Coleta) time.Time {
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(strings.TrimPrefix(c.Texto("sistema/instalacao.txt"), "\ufeff")))
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// regrasEventosWindows analisa o CSV de eventos-chave.
func regrasEventosWindows(c *Coleta) []Achado {
	var as []Achado
	instalacao := instalacaoDoWindows(c)
	// daInstalacao rebaixa para informativo o achado de evento que o próprio
	// instalador do Windows gera (contas e grupos iniciais, serviços de fábrica)
	daInstalacao := func(a Achado, quando time.Time) Achado {
		if instalacao.IsZero() || quando.IsZero() || quando.Before(instalacao.Add(-janelaDaInstalacao)) || quando.After(instalacao.Add(janelaDaInstalacao)) {
			return a
		}
		a.Severidade = Info
		a.Explicacao += " O evento é do período de instalação do Windows (" + instalacao.Format("2006-01-02 15:04") + " UTC), quando o próprio instalador cria contas, grupos e serviços."
		return a
	}
	falhas := map[string]int{}
	falhaEx := map[string]string{}
	for _, r := range c.CSV("logs/eventos_chave.csv") {
		id, log, dados, msg := r["Id"], r["Log"], r["Dados"], r["Mensagem"]
		t := tempo(r["HorarioUTC"])
		arq := "logs/eventos_chave.csv"
		campos := strings.Split(dados, " | ")
		campo := func(i int) string {
			if i < len(campos) {
				return strings.TrimSpace(campos[i])
			}
			return ""
		}
		switch {
		case log == "Security" && id == "1102":
			as = append(as, novo("win.evento.log_limpo", Critica, "evasao", "T1070.001",
				"Log de Segurança foi apagado (evento 1102)", "Alguém limpou o log de auditoria, o que destrói evidências. Raramente é feito em operação normal.",
				"Identifique a conta que limpou o log e trate o equipamento como comprometido.").com(arq, resumir(msg, 400)).em(t))
		case log == "System" && id == "104":
			as = append(as, novo("win.evento.log_limpo_sistema", Alta, "evasao", "T1070.001",
				"Um log de eventos foi apagado (evento 104)", "Um log do Windows foi limpo.", "Verifique quem limpou e por quê.").com(arq, resumir(msg, 400)).em(t))
		case log == "Security" && id == "4720":
			as = append(as, daInstalacao(novo("win.evento.conta_criada", Media, "contas", "T1136.001",
				"Conta de usuário criada: "+campo(0), "Uma conta nova foi criada no período analisado.",
				"Confirme se a criação tem chamado ou autorização correspondente.").com(arq, resumir(dados, 300)).em(t).chave("evtuser|"+strings.ToLower(campo(0))), t))
		case log == "Security" && (id == "4732" || id == "4728" || id == "4756"):
			sev := Media
			if strings.Contains(dados, "S-1-5-32-544") || regexp.MustCompile(`(?i)admin`).MatchString(dados) {
				sev = Alta
			}
			as = append(as, daInstalacao(novo("win.evento.grupo_privilegiado", sev, "contas", "T1098",
				"Conta incluída em grupo de segurança (evento "+id+")", "Uma conta foi adicionada a um grupo. Inclusões no grupo Administradores dão controle total da máquina.",
				"Confirme a autorização e remova a conta do grupo se não houver.").com(arq, resumir(dados, 300)).em(t), t))
		case log == "System" && id == "7045":
			sev := Media
			if caminhoSuspeitoWindows(dados) {
				sev = Alta
			}
			if pp, ok := casar(padroesCmdWindows, dados); ok {
				sev = max(sev, pp.sev)
			}
			instalado := novo("win.evento.servico_instalado", sev, "persistencia", "T1543.003",
				"Serviço instalado: "+campo(0), "Um serviço novo foi instalado no período. Ferramentas como PsExec e muitos malwares instalam serviços.",
				"Confira se a instalação corresponde a software autorizado.").com(arq, resumir(dados, 400)).em(t)
			if sev == Media { // serviço em pasta suspeita ou com comando suspeito não é do instalador
				instalado = daInstalacao(instalado, t)
			}
			as = append(as, instalado)
		case log == "Security" && id == "4698":
			as = append(as, novo("win.evento.tarefa_criada", Media, "persistencia", "T1053.005",
				"Tarefa agendada criada (evento 4698)", "Uma tarefa agendada foi criada no período analisado.",
				"Confira a ação da tarefa em persistencia/tarefas_detalhe.csv.").com(arq, resumir(msg, 400)).em(t))
		case log == "Security" && id == "4625":
			// Propriedades do 4625: 5 = conta alvo, 19 = IP de origem.
			k := campo(5) + " de " + campo(19)
			falhas[k]++
			falhaEx[k] = r["HorarioUTC"]
		case strings.HasPrefix(log, "Microsoft-Windows-PowerShell") && id == "4104":
			if pp, ok := casar(padroesCmdWindows, msg); ok {
				as = append(as, novo("win.evento.powershell", max(pp.sev, Alta), pp.categoria, pp.tecnica,
					"Script PowerShell suspeito registrado (evento 4104)", "O log de blocos de script do PowerShell registrou "+pp.motivo+". O evento mostra o código já decodificado.",
					"Leia o script completo no evento e procure o mesmo conteúdo em outras máquinas.").com(arq, resumir(msg, 600)).em(t))
			}
		case strings.Contains(log, "Defender") && (id == "1116" || id == "1117" || id == "1006" || id == "1007"):
			as = append(as, novo("win.evento.defender", Alta, "malware", "",
				"Detecção do Microsoft Defender (evento "+id+")", "O antivírus registrou uma ameaça.", "Verifique se a ameaça foi removida e qual foi a origem.").
				com(arq, resumir(msg, 400)).em(t))
		case strings.Contains(log, "Defender") && id == "5001":
			as = append(as, novo("win.evento.defender_off", Alta, "evasao", "T1562.001",
				"Proteção em tempo real do Defender foi desligada (evento 5001)", "A proteção em tempo real foi desativada.", "Investigue quem desativou.").
				com(arq, resumir(msg, 300)).em(t))
		case log == "Security" && id == "4688":
			if pp, ok := casar(padroesCmdWindows, msg); ok {
				as = append(as, novo("win.evento.processo", pp.sev, pp.categoria, pp.tecnica,
					"Execução suspeita registrada pela auditoria de processos (4688)", "A auditoria registrou "+pp.motivo+".", "Veja a linha de comando completa e o usuário no evento.").
					com(arq, resumir(msg, 500)).em(t))
			}
		}
	}
	for k, n := range falhas {
		if n >= 10 {
			as = append(as, novo("win.evento.forca_bruta", Media, "credenciais", "T1110",
				fmt.Sprintf("%d falhas de logon para %s", n, k), "Muitas tentativas de senha com falha indicam ataque de força bruta ou de pulverização de senhas.",
				"Bloqueie o IP de origem, verifique se houve logon bem-sucedido em seguida (4624) e reforce MFA.").
				com("logs/eventos_chave.csv", fmt.Sprintf("%d eventos 4625, último em %s", n, falhaEx[k])).em(tempo(falhaEx[k])))
		}
	}
	return as
}
