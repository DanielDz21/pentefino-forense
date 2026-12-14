package analysis

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/cron"
)

var (
	reAuthFalha  = regexp.MustCompile(`Failed password for (?:invalid user )?(\S+) from (\S+)`)
	reAuthAceito = regexp.MustCompile(`Accepted (\S+) for (\S+) from (\S+)`)
	reJournalTS  = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?[+-]\d{2}:?\d{2})`)
	dirsSUID     = []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/lib/", "/lib64/", "/snap/", "/opt/google/chrome/", "/usr/local/bin/",
		"/var/lib/docker/", "/var/lib/containerd/", "/var/lib/snapd/", "/var/lib/flatpak/", "/usr/share/code/", "/opt/"}
)

func regrasLinux(c *Coleta) []Achado {
	var as []Achado

	// Processos lidos de /proc.
	porPID := map[string]map[string]string{}
	for _, r := range c.CSV("processos/processos_proc.csv") {
		porPID[r["pid"]] = r
		if r["sha256_exe"] != "" && r["sha256_exe"] == c.Manifest.ToolSHA256 {
			continue // o próprio coletor
		}
		exe, cmd, nome := r["exe"], r["cmdline"], r["nome"]
		trecho := fmt.Sprintf("PID %s (pai %s, uid %s) %s | %s", r["pid"], r["ppid"], r["uid"], exe, resumir(cmd, 300))
		t := tempo(r["inicio_utc"])
		if r["exe_apagado"] == "true" {
			sev, expl := Alta, "O executável deste processo foi apagado do disco depois de iniciado. Isso acontece em atualizações de pacotes, mas também é técnica comum de malware para esconder o arquivo."
			if caminhoSuspeitoLinux(exe) {
				sev, expl = Critica, "O processo roda a partir de um arquivo apagado em diretório temporário ou em memória (memfd). É um forte indício de implante malicioso."
			}
			as = append(as, novo("lnx.processo.exe_apagado", sev, "evasao", "T1070.004",
				"Processo com executável apagado: "+nome, expl,
				"O hash foi calculado a partir da memória (/proc/<pid>/exe). Copie o binário com 'cp /proc/<pid>/exe' antes de encerrar o processo e analise-o.").
				com("processos/processos_proc.csv", trecho+" | sha256 "+r["sha256_exe"]).em(t).chave("proc|"+exe).arq("/proc/"+r["pid"]+"/exe"))
		} else if exe != "" && caminhoSuspeitoLinux(exe) {
			as = append(as, novo("lnx.processo.caminho", Alta, "execucao", "T1074.001",
				"Processo executando de diretório temporário: "+nome, "Programas legítimos não rodam de /tmp, /dev/shm ou /var/tmp, locais usados por invasores para deixar ferramentas.",
				"Copie o binário, calcule o hash e verifique como ele chegou à máquina.").
				com("processos/processos_proc.csv", trecho).em(t).chave("proc|"+exe).arq(exe).hash(r["sha256_exe"]))
		}
		if strings.HasPrefix(exe, "/memfd:") {
			as = append(as, novo("lnx.processo.memfd", Critica, "evasao", "T1620",
				"Processo executando a partir da memória (memfd): "+nome, "O programa foi carregado direto na memória, sem arquivo no disco: técnica de malware sem arquivo.",
				"Preserve a memória do processo e isole a máquina.").com("processos/processos_proc.csv", trecho).em(t).chave("memfd|"+exe))
		}
		// Disfarce de thread do kernel: nome entre colchetes ou kworker com executável em disco.
		if exe != "" && regexp.MustCompile(`^(kworker|kthreadd|ksoftirqd|migration|rcu_|watchdog)`).MatchString(nome) {
			as = append(as, novo("lnx.processo.disfarce", Critica, "evasao", "T1036",
				"Processo disfarçado de thread do kernel: "+nome, "Threads do kernel não têm executável em disco. Um processo com esse nome e com executável está se passando por componente do sistema.",
				"Isole a máquina e analise o executável.").com("processos/processos_proc.csv", trecho).em(t).chave("disfarce|"+exe))
		}
		if pp, ok := casar(padroesCmdLinux, cmd); ok {
			as = append(as, novo("lnx.processo.comando", pp.sev, pp.categoria, pp.tecnica,
				"Processo com linha de comando suspeita: "+nome, "A linha de comando indica "+pp.motivo+".",
				"Identifique o usuário e o processo pai; se não for legítimo, isole a máquina antes de encerrar o processo.").
				com("processos/processos_proc.csv", trecho).em(t).chave("proccmd|"+exe+"|"+cmd))
		}
	}

	// Conexões.
	shells := regexp.MustCompile(`^(bash|sh|dash|zsh|nc|ncat|netcat|socat|python[0-9.]*|perl|ruby|php|telnet)$`)
	for _, r := range c.CSV("rede/conexoes_proc.csv") {
		proc := porPID[r["pid"]]
		exe := ""
		if proc != nil {
			exe = proc["exe"]
		}
		trecho := fmt.Sprintf("%s %s:%s -> %s:%s %s | PID %s %s %s", r["protocolo"], r["endereco_local"], r["porta_local"], r["endereco_remoto"], r["porta_remota"], r["estado"], r["pid"], r["processo"], exe)
		switch {
		case r["estado"] == "ESTABLISHED" && ipPublico(r["endereco_remoto"]) && shells.MatchString(r["processo"]):
			as = append(as, novo("lnx.rede.shell_reverso", Critica, "rede", "T1059.004",
				"Interpretador conectado a endereço externo: "+r["processo"], "Um shell ou interpretador com conexão de rede ativa para a internet é a forma típica de shell reverso.",
				"Isole a máquina, bloqueie o IP remoto e preserve o processo.").com("rede/conexoes_proc.csv", trecho))
		case exe != "" && caminhoSuspeitoLinux(exe) && (r["estado"] == "LISTEN" || r["estado"] == "ESTABLISHED"):
			as = append(as, novo("lnx.rede.processo_suspeito", Alta, "rede", "T1571",
				"Processo de diretório temporário com conexão de rede: "+r["processo"], "Um programa rodando de local suspeito está usando a rede.",
				"Bloqueie a comunicação e analise o executável.").com("rede/conexoes_proc.csv", trecho))
		}
	}

	// ld.so.preload.
	for _, f := range c.Arquivos("arquivos/etc/ld.so.preload") {
		if strings.TrimSpace(c.Texto(f)) != "" {
			as = append(as, novo("lnx.persistencia.preload", Critica, "persistencia", "T1574.006",
				"/etc/ld.so.preload está em uso", "Esse arquivo força o carregamento de uma biblioteca em todos os programas. É a técnica mais comum de rootkit em modo usuário no Linux, capaz de esconder processos e arquivos.",
				"Analise a biblioteca listada. Considere que a coleta pode ter sido enganada e faça uma análise offline do disco.").com(f, resumir(c.Texto(f), 300)).chave("preload"))
		}
	}

	// Contas com UID 0 além do root.
	for _, l := range c.Linhas("arquivos/etc/passwd") {
		f := strings.Split(l, ":")
		if len(f) >= 7 && f[2] == "0" && f[0] != "root" {
			as = append(as, novo("lnx.contas.uid0", Critica, "contas", "T1136.001",
				"Conta com UID 0 (equivalente a root): "+f[0], "Qualquer conta com UID 0 tem poder total sobre o sistema. Além do root, isso quase sempre é uma porta dos fundos.",
				"Desabilite a conta e investigue sua criação.").com("arquivos/etc/passwd", l).chave("uid0|"+f[0]))
		}
	}

	// Cron, systemd e arquivos de shell.
	conteudo := func(glob, regra, tecnica, titulo, expl string) {
		for _, f := range c.Arquivos(glob) {
			// Scripts de pacotes (cron.daily etc.) são programas inteiros: só padrões críticos.
			minimo := Info
			if regexp.MustCompile(`/cron\.(hourly|daily|weekly|monthly)/|/profile\.d/`).MatchString(f) {
				minimo = Critica
			}
			for _, l := range c.Linhas(f) {
				lt := strings.TrimSpace(l)
				if lt == "" || strings.HasPrefix(lt, "#") {
					continue
				}
				if pp, ok := casar(padroesCmdLinux, lt); ok && pp.sev >= minimo {
					e, _ := c.Entrada(f)
					as = append(as, novo(regra, max(pp.sev, Alta), "persistencia", tecnica, titulo+": "+f[strings.LastIndex(f, "/")+1:],
						expl+" A linha indica "+pp.motivo+".", "Remova a entrada após preservar a evidência e investigue como ela foi criada.").
						com(f, lt).em(e.SourceMTime).chave(regra+"|"+f+"|"+lt))
				}
			}
		}
	}
	for _, g := range []string{"arquivos/etc/crontab", "arquivos/etc/cron.*/*", "arquivos/var/spool/cron/*", "arquivos/var/spool/cron/crontabs/*", "arquivos/etc/anacrontab"} {
		conteudo(g, "lnx.persistencia.cron", "T1053.003", "Agendamento cron suspeito", "O cron executa comandos periodicamente.")
	}
	as = append(as, regrasCronAlvos(c)...)
	for _, g := range []string{"arquivos/etc/systemd/system/*", "arquivos/home/*/.config/systemd/user/*", "arquivos/root/.config/systemd/user/*"} {
		conteudo(g, "lnx.persistencia.systemd", "T1543.002", "Serviço systemd suspeito", "Unidades systemd são iniciadas automaticamente.")
		for _, f := range c.Arquivos(g) {
			for _, l := range c.Linhas(f) {
				if strings.HasPrefix(strings.TrimSpace(l), "ExecStart") && caminhoSuspeitoLinux(l) {
					as = append(as, novo("lnx.persistencia.systemd_caminho", Alta, "persistencia", "T1543.002",
						"Serviço systemd executa arquivo de diretório temporário: "+f[strings.LastIndex(f, "/")+1:],
						"O serviço inicia um programa em local gravável por qualquer usuário.", "Desabilite a unidade e analise o executável.").com(f, strings.TrimSpace(l)))
				}
			}
		}
	}
	for _, g := range []string{"arquivos/etc/profile", "arquivos/etc/profile.d/*", "arquivos/etc/bash.bashrc", "arquivos/etc/rc.local", "arquivos/root/.bashrc", "arquivos/root/.profile", "arquivos/home/*/.bashrc", "arquivos/home/*/.profile", "arquivos/home/*/.bash_profile", "arquivos/home/*/.zshrc"} {
		conteudo(g, "lnx.persistencia.shell_rc", "T1546.004", "Arquivo de inicialização do shell alterado", "Este arquivo roda sempre que um usuário abre um shell.")
	}

	// Históricos de comandos.
	for _, g := range []string{"arquivos/root/.*_history", "arquivos/home/*/.*_history"} {
		for _, f := range c.Arquivos(g) {
			n := 0
			for _, l := range c.Linhas(f) {
				if pp, ok := casar(padroesCmdLinux, l); ok && n < 20 {
					n++
					as = append(as, novo("lnx.historico.comando", min(pp.sev, Alta), pp.categoria, pp.tecnica,
						"Comando suspeito no histórico: "+f[len("arquivos/"):], "O histórico registra "+pp.motivo+".",
						"Reconstrua a sequência de comandos do usuário no histórico completo.").com(f, strings.TrimSpace(l)))
				}
			}
		}
	}

	// SUID fora de diretórios do sistema.
	for _, l := range c.Linhas("arquivos/suid_sgid.txt") {
		f := strings.Fields(l)
		if len(f) < 7 {
			continue
		}
		pth := strings.Join(f[6:], " ")
		padrao := false
		for _, d := range dirsSUID {
			if strings.HasPrefix(pth, d) {
				padrao = true
				break
			}
		}
		if !padrao {
			as = append(as, novo("lnx.arquivos.suid", Alta, "persistencia", "T1548.001",
				"Binário SUID/SGID fora dos diretórios do sistema", "Um executável com SUID roda com os privilégios do dono (geralmente root). Fora das pastas do sistema, é típico de porta dos fundos para escalar privilégio.",
				"Remova o bit SUID (chmod u-s) após preservar o arquivo e analise-o.").com("arquivos/suid_sgid.txt", l).chave("suid|"+pth).arq(pth))
		}
	}

	// Diretórios temporários: executáveis.
	var lista, caminhosTemp []string
	for _, r := range c.CSV("arquivos/temporarios.csv") {
		if strings.HasPrefix(r["modo"], "-") && strings.Contains(r["modo"], "x") && !c.ehOColetor(r["sha256"]) {
			lista = append(lista, r["mtime_utc"]+"  "+r["modo"]+"  "+r["caminho"]+"  "+r["sha256"])
			caminhosTemp = append(caminhosTemp, r["caminho"])
		}
	}
	if len(lista) > 0 {
		sort.Sort(sort.Reverse(sort.StringSlice(lista)))
		a := novo("lnx.arquivos.executaveis_temp", Media, "execucao", "T1074.001",
			fmt.Sprintf("%d arquivo(s) executável(is) em /tmp, /var/tmp ou /dev/shm", len(lista)),
			"Arquivos executáveis em diretórios temporários merecem atenção, principalmente os recentes ou ocultos (nome começando com ponto).",
			"Compare os hashes com inteligência de ameaças e remova o que não tiver origem conhecida.")
		for i, l := range lista {
			if i == 15 {
				a = a.com("arquivos/temporarios.csv", fmt.Sprintf("... e mais %d", len(lista)-15))
				break
			}
			a = a.com("arquivos/temporarios.csv", l)
		}
		as = append(as, a.arq(caminhosTemp...))
	}

	// Autenticação: força bruta e força bruta seguida de sucesso.
	falhas := map[string]int{}
	ultimo := map[string]string{}
	var aceitos []string
	arquivosAuth := append(c.Arquivos("arquivos/var/log/auth.log*"), c.Arquivos("arquivos/var/log/secure*")...)
	if len(arquivosAuth) == 0 {
		arquivosAuth = []string{"logs/journal_7d.txt"}
	}
	for _, f := range arquivosAuth {
		for _, l := range c.Linhas(f) {
			if m := reAuthFalha.FindStringSubmatch(l); m != nil {
				falhas[m[2]]++
				ultimo[m[2]] = l
			} else if m := reAuthAceito.FindStringSubmatch(l); m != nil {
				aceitos = append(aceitos, m[3]+"\x00"+l)
			}
		}
	}
	for ip, n := range falhas {
		if n < 10 {
			continue
		}
		a := novo("lnx.auth.forca_bruta", Media, "credenciais", "T1110",
			fmt.Sprintf("%d falhas de login SSH vindas de %s", n, ip), "Muitas tentativas de senha com falha indicam ataque de força bruta.",
			"Bloqueie o IP, desative login por senha no SSH e use chaves ou MFA.").com(arquivosAuth[0], ultimo[ip])
		for _, ac := range aceitos {
			if strings.HasPrefix(ac, ip+"\x00") {
				a.Severidade = Critica
				a.Titulo = fmt.Sprintf("Força bruta seguida de login bem-sucedido a partir de %s", ip)
				a.Explicacao = "O mesmo endereço errou a senha muitas vezes e depois conseguiu entrar. É muito provável que a senha tenha sido descoberta."
				a.Recomendacao = "Troque a senha da conta, encerre as sessões, revise o que foi feito após o login e isole a máquina."
				a = a.com(arquivosAuth[0], ac[len(ip)+1:])
				break
			}
		}
		as = append(as, a)
	}
	return as
}

// regrasCronAlvos olha o que os agendamentos do cron executam, e não só o
// texto da linha: um cron que chama um arquivo de pasta temporária, e um
// script chamado pelo cron que contém comando malicioso.
func regrasCronAlvos(c *Coleta) []Achado {
	var as []Achado
	for _, g := range []string{"arquivos/etc/crontab", "arquivos/etc/cron.d/*", "arquivos/var/spool/cron/*", "arquivos/var/spool/cron/crontabs/*", "arquivos/etc/anacrontab"} {
		for _, f := range c.Arquivos(g) {
			formato, ok := cron.FormatoDe(f)
			if !ok {
				continue
			}
			e, _ := c.Entrada(f)
			for _, l := range c.Linhas(f) {
				ag, ok := cron.Interpretar(l, formato)
				if !ok {
					continue
				}
				for _, alvo := range cron.Alvos(ag.Comando) {
					if !cron.EmPastaTemporaria(alvo) {
						continue
					}
					as = append(as, novo("lnx.persistencia.cron_caminho", Alta, "persistencia", "T1053.003",
						"Cron executa arquivo de diretório temporário: "+f[strings.LastIndex(f, "/")+1:],
						"O agendamento executa "+alvo+", que fica numa pasta em que qualquer usuário grava. Programa legítimo não costuma ser instalado ali; é um lugar comum para o atacante deixar o que quer manter rodando.",
						"Preserve o arquivo executado, analise-o e remova o agendamento depois de investigar quem o criou.").
						com(f, strings.TrimSpace(l)).em(e.SourceMTime).chave("cron_caminho|"+f+"|"+alvo).arq(alvo))
				}
			}
		}
	}

	const arq = "persistencia/cron_alvos.jsonl"
	for _, l := range c.Linhas(arq) {
		var a struct {
			Caminho  string   `json:"caminho"`
			CitadoEm []string `json:"citado_em"`
			MtimeUTC string   `json:"mtime_utc"`
			SHA256   string   `json:"sha256"`
			Conteudo string   `json:"conteudo"`
		}
		if json.Unmarshal([]byte(l), &a) != nil || a.Conteudo == "" {
			continue
		}
		// Script instalado em pasta do sistema costuma vir de pacote e é um
		// programa inteiro: ali só valem os padrões críticos. Nos demais
		// (/usr/local, /opt, /home, /tmp), valem os de severidade alta.
		minimo := Alta
		for _, d := range []string{"/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/usr/share/", "/bin/", "/sbin/", "/lib/", "/etc/cron."} {
			if strings.HasPrefix(a.Caminho, d) {
				minimo = Critica
				break
			}
		}
		var linhas, motivos []string
		sev := Info
		for _, s := range strings.Split(a.Conteudo, "\n") {
			st := strings.TrimSpace(s)
			if st == "" || strings.HasPrefix(st, "#") {
				continue
			}
			pp, ok := casar(padroesCmdLinux, st)
			if !ok || pp.sev < minimo {
				continue
			}
			sev = max(sev, pp.sev)
			linhas = append(linhas, st)
			if !slices.Contains(motivos, pp.motivo) {
				motivos = append(motivos, pp.motivo)
			}
		}
		if len(linhas) == 0 {
			continue
		}
		ach := novo("lnx.persistencia.cron_script", sev, "persistencia", "T1053.003",
			"Script chamado pelo cron contém comando suspeito: "+a.Caminho,
			"O cron executa este script periodicamente (agendado em "+strings.Join(a.CitadoEm, ", ")+"). O conteúdo indica "+strings.Join(motivos, "; ")+". A linha do agendamento, sozinha, não mostra isso.",
			"Preserve o script (SHA-256 "+a.SHA256+"), remova o agendamento e investigue quem criou ou alterou o arquivo.").
			chave("cron_script|" + a.Caminho).arq(a.Caminho).hash(a.SHA256)
		for i, s := range linhas {
			if i == 5 {
				ach = ach.com(arq, fmt.Sprintf("%s: ... e mais %d linha(s)", a.Caminho, len(linhas)-5))
				break
			}
			ach = ach.com(arq, a.Caminho+": "+s)
		}
		if t, err := time.Parse(time.RFC3339, a.MtimeUTC); err == nil {
			ach = ach.em(t)
		}
		as = append(as, ach)
	}
	return as
}
