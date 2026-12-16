package analysis

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Contêineres: regras sobre a configuração (privilégio, montagens, espaços de
// nomes da máquina), sobre a camada gravável (binário que não veio da imagem)
// e sobre os processos (processo de contêiner que saiu do isolamento).

const (
	arqIsolamento = "processos/isolamento.csv"
	arqCamadas    = "conteineres/camadas.jsonl"
	arqProcessos  = "processos/processos_proc.csv"

	maxArquivosDaCamada   = 500000
	maxBinariosNoAchado   = 12
	maxLinhasDeIsolamento = 500000
)

// ArquivoDeCamada é um arquivo da camada gravável de um contêiner.
type ArquivoDeCamada struct {
	Conteiner  string `json:"conteiner,omitempty"`
	Montagem   string `json:"montagem"`
	Camada     string `json:"camada"`
	Caminho    string `json:"caminho"`
	Tipo       string `json:"tipo"`
	Modo       string `json:"modo"`
	Bytes      int64  `json:"bytes"`
	Modificado string `json:"modificado_utc"`
	Executavel bool   `json:"executavel"`
	ELF        bool   `json:"elf"`
	Script     bool   `json:"script"`
	SHA256     string `json:"sha256"`
}

// isolamento é o grupo de controle e os espaços de nomes de um processo.
type isolamento struct {
	PID    int
	Cgroup string
	NS     map[string]string
}

// idNoCgroup acha a identificação de contêiner (64 dígitos hexadecimais) no
// caminho do grupo de controle: /docker/<id>, docker-<id>.scope,
// cri-containerd-<id>.scope, crio-<id>.scope, libpod-<id>.scope,
// /kubepods/.../<id>.
var idNoCgroup = regexp.MustCompile(`[0-9a-f]{64}`)

func conteinerDoCgroup(cg string) string {
	ids := idNoCgroup.FindAllString(cg, -1)
	if len(ids) == 0 {
		return ""
	}
	return ids[len(ids)-1] // o mais interno
}

func lerIsolamento(c *Coleta) (map[int]isolamento, error) {
	f, err := c.AbrirFluxo(arqIsolamento)
	if err != nil {
		return nil, nil
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	cab, err := r.Read()
	if err != nil {
		return nil, err
	}
	col := map[string]int{}
	for i, n := range cab {
		col[n] = i
	}
	if _, ok := col["pid"]; !ok {
		return nil, fmt.Errorf("%s sem a coluna pid", arqIsolamento)
	}
	out := map[int]isolamento{}
	for n := 0; n < maxLinhasDeIsolamento; n++ {
		l, err := r.Read()
		if err != nil {
			break
		}
		pid, err := strconv.Atoi(l[col["pid"]])
		if err != nil {
			continue
		}
		iso := isolamento{PID: pid, NS: map[string]string{}}
		for nome, i := range col {
			if i >= len(l) {
				continue
			}
			switch {
			case nome == "cgroup":
				iso.Cgroup = l[i]
			case strings.HasPrefix(nome, "ns_"):
				iso.NS[strings.TrimPrefix(nome, "ns_")] = l[i]
			}
		}
		out[pid] = iso
	}
	return out, nil
}

// processosDaColeta devolve nome, executável e linha de comando por PID.
func processosDaColeta(c *Coleta) map[int][3]string {
	out := map[int][3]string{}
	f, err := c.AbrirFluxo(arqProcessos)
	if err != nil {
		return out
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	cab, err := r.Read()
	if err != nil {
		return out
	}
	col := map[string]int{}
	for i, n := range cab {
		col[n] = i
	}
	pega := func(l []string, n string) string {
		if i, ok := col[n]; ok && i < len(l) {
			return l[i]
		}
		return ""
	}
	for {
		l, err := r.Read()
		if err != nil {
			break
		}
		if pid, err := strconv.Atoi(pega(l, "pid")); err == nil {
			out[pid] = [3]string{pega(l, "nome"), pega(l, "exe"), pega(l, "cmdline")}
		}
	}
	return out
}

// lerCamadas lê o artefato da camada gravável. Devolve os arquivos, o número
// de camadas e se alguma listagem foi cortada.
func lerCamadas(c *Coleta) (arqs []ArquivoDeCamada, camadas int, cortada bool, err error) {
	f, errAbrir := c.AbrirFluxo(arqCamadas)
	if errAbrir != nil {
		return nil, 0, false, nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<16), 4<<20)
	for sc.Scan() {
		var e struct {
			ArquivoDeCamada
			Entradas *int `json:"entradas"`
			Cortada  bool `json:"cortada"`
		}
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			err = fmt.Errorf("linha que não é JSON em %s", arqCamadas)
			continue
		}
		if e.Caminho == "" {
			camadas++
			cortada = cortada || e.Cortada
			continue
		}
		if len(arqs) >= maxArquivosDaCamada {
			cortada = true
			break
		}
		arqs = append(arqs, e.ArquivoDeCamada)
	}
	return arqs, camadas, cortada, err
}

// conteinerDaCamada liga a camada a um contêiner: a identificação completa
// aparece no ponto de montagem (containerd e Docker recente) ou a pasta é a
// que o "inspect" informa (Docker antigo, Podman, CRI-O).
func conteinerDaCamada(a ArquivoDeCamada, cs []Conteiner) *Conteiner {
	for i := range cs {
		k := &cs[i]
		if len(k.idCompleto) >= 32 && strings.Contains(a.Montagem, k.idCompleto) {
			return k
		}
		if k.camada != "" && path.Clean(k.camada) == path.Clean(a.Camada) {
			return k
		}
		if k.raiz != "" && path.Clean(k.raiz) == path.Clean(a.Montagem) {
			return k
		}
	}
	return nil
}

var (
	pastasDeBinarios   = []string{"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/", "/usr/libexec/"}
	pastasTemporarias  = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/", "/var/run/"}
	caminhosSensiveis  = []string{"/etc", "/root", "/boot", "/proc", "/sys", "/dev", "/home", "/var/lib/kubelet", "/var/lib/docker", "/var/lib/containerd", "/var/lib/etcd", "/etc/kubernetes", "/etc/shadow", "/etc/passwd", "/etc/sudoers", "/etc/sudoers.d", "/etc/ssh", "/etc/cron.d", "/etc/crontab", "/etc/systemd", "/root/.ssh", "/var/spool/cron", "/var/run", "/run"}
	soquetesDeRuntime  = []string{"docker.sock", "containerd.sock", "crio.sock", "podman.sock", "cri-dockerd.sock", "dockershim.sock"}
	capacidadesDeRisco = map[string]string{
		"SYS_ADMIN": "administração do sistema (montar, mexer em espaços de nomes)", "SYS_MODULE": "carregar módulo no kernel",
		"SYS_PTRACE": "depurar e ler a memória de outros processos", "SYS_RAWIO": "acesso bruto a dispositivos",
		"DAC_READ_SEARCH": "ler qualquer arquivo ignorando permissões", "DAC_OVERRIDE": "", "BPF": "carregar programas eBPF",
		"SYS_BOOT": "reiniciar a máquina", "ALL": "todas as capacidades",
	}
)

func temPrefixo(s string, ps []string) bool {
	for _, p := range ps {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// doSistemaDoCluster diz se o contêiner é dos componentes do próprio
// Kubernetes (espaço kube-system): eles usam, de forma legítima, privilégio,
// rede e pastas da máquina.
func doSistemaDoCluster(k Conteiner) bool { return k.EspacoK8s == "kube-system" }

// regrasDeConfiguracao avalia a configuração de cada contêiner.
func regrasDeConfiguracao(cs []Conteiner) []Achado {
	var as []Achado
	for _, k := range cs {
		nome := k.Nome
		if k.Pod != "" {
			nome = k.EspacoK8s + "/" + k.Pod + "/" + k.Nome
		}
		trecho := fmt.Sprintf("%s %s imagem %s estado %s comando %q montagens %v", k.ID, nome, k.Imagem, k.Estado, k.Comando, k.Montagens)
		if k.Privilegiado {
			trecho += " privilegiado"
		}
		if len(k.Capacidades) > 0 {
			trecho += fmt.Sprintf(" capacidades %v", k.Capacidades)
		}
		if k.PID == "host" {
			trecho += " processos da máquina visíveis"
		}
		sev := func(s Severidade) Severidade {
			if doSistemaDoCluster(k) {
				return Baixa
			}
			return s
		}
		nota := ""
		if doSistemaDoCluster(k) {
			nota = " Este contêiner é do espaço kube-system, onde ficam os componentes do próprio Kubernetes, que usam esse acesso de forma legítima; por isso a severidade é baixa. Um invasor também pode criar pods ali: confira se o pod é um componente conhecido do cluster."
		}
		raiz, soquete := false, ""
		var sensiveis []string
		for _, m := range k.Montagens {
			origem := strings.SplitN(m, " -> ", 2)[0]
			switch {
			case origem == "/":
				raiz = true
			case func() bool {
				for _, s := range soquetesDeRuntime {
					if strings.HasSuffix(origem, "/"+s) {
						soquete = s
						return true
					}
				}
				return false
			}():
			default:
				for _, s := range caminhosSensiveis {
					if path.Clean(origem) == s {
						sensiveis = append(sensiveis, origem)
						break
					}
				}
			}
		}
		chave := k.Origem + "|" + nome + "|" + k.Imagem
		var caps []string
		for _, cp := range k.Capacidades {
			cp = strings.TrimPrefix(strings.ToUpper(cp), "CAP_")
			if d, ok := capacidadesDeRisco[cp]; ok && d != "" {
				caps = append(caps, cp+" ("+d+")")
			}
		}
		// Um achado por contêiner, o mais grave: a evidência traz a configuração inteira.
		switch {
		case raiz:
			as = append(as, novo("lnx.conteiner.raiz_montada", sev(Alta), "privilegios", "T1611", "Contêiner com a raiz da máquina montada: "+nome,
				"O contêiner enxerga todo o sistema de arquivos da máquina hospedeira. Quem controla o contêiner pode ler e alterar qualquer arquivo dela; é uma técnica conhecida de escape e de persistência."+nota,
				"Confirme com o responsável se o contêiner é conhecido. Se não for, preserve a imagem e o contêiner (docker export, ou a camada gravável) antes de removê-lo.").
				com(k.arquivo, trecho).em(k.Criado).chave("conteiner.raiz|"+chave))
		case k.Privilegiado:
			as = append(as, novo("lnx.conteiner.privilegiado", sev(Media), "privilegios", "T1611", "Contêiner em modo privilegiado: "+nome,
				"O modo privilegiado dá ao contêiner acesso aos dispositivos e às capacidades do kernel da máquina hospedeira, o que permite escapar do isolamento. Alguns agentes de monitoramento e de rede usam esse modo de forma legítima."+nota,
				"Confirme a origem da imagem e quem criou o contêiner.").
				com(k.arquivo, trecho).em(k.Criado).chave("conteiner.priv|"+chave))
		case len(sensiveis) > 0:
			as = append(as, novo("lnx.conteiner.caminho_sensivel", sev(Media), "privilegios", "T1611", "Contêiner com pasta sensível da máquina montada: "+nome,
				"O contêiner tem montada uma pasta da máquina hospedeira que guarda configuração, credenciais ou o estado do próprio runtime ("+strings.Join(sensiveis, ", ")+"). Com escrita ali é possível criar contas, tarefas agendadas ou chaves de acesso na máquina."+nota,
				"Confirme se a montagem é necessária e se é só de leitura. Em pod do Kubernetes, é o volume hostPath do manifesto.").
				com(k.arquivo, trecho).em(k.Criado).chave("conteiner.caminho|"+chave))
		case len(caps) > 0:
			as = append(as, novo("lnx.conteiner.capacidade_perigosa", sev(Media), "privilegios", "T1611", "Contêiner com capacidade do kernel que permite sair do isolamento: "+nome,
				"O contêiner recebeu capacidades além do padrão: "+strings.Join(caps, "; ")+". Com elas um processo do contêiner pode agir sobre a máquina hospedeira."+nota,
				"Confirme se a aplicação precisa dessas capacidades e quem criou o contêiner.").
				com(k.arquivo, trecho).em(k.Criado).chave("conteiner.cap|"+chave))
		case k.PID == "host":
			as = append(as, novo("lnx.conteiner.processos_da_maquina", sev(Baixa), "privilegios", "T1611", "Contêiner que enxerga os processos da máquina: "+nome,
				"O contêiner roda no espaço de processos da máquina hospedeira: vê todos os processos e, com a capacidade certa, pode ler a memória deles ou entrar nos espaços de nomes da máquina."+nota,
				"Confirme se é uma ferramenta de monitoramento conhecida.").
				com(k.arquivo, trecho).em(k.Criado).chave("conteiner.pid|"+chave))
		case soquete != "":
			as = append(as, novo("lnx.conteiner.soquete", Baixa, "privilegios", "T1610", "Contêiner com acesso ao soquete do runtime ("+soquete+"): "+nome,
				"Com o soquete do runtime montado, o contêiner pode criar outros contêineres, inclusive privilegiados. É comum em ferramentas de administração e de CI.",
				"Confirme se o contêiner é uma ferramenta de administração conhecida.").
				com(k.arquivo, trecho).em(k.Criado).chave("conteiner.sock|"+chave))
		}
	}
	return as
}

// regrasDeCamada procura, na camada gravável, o que pode ser executado e não
// veio da imagem.
func regrasDeCamada(arqs []ArquivoDeCamada, cs []Conteiner) []Achado {
	type grupo struct {
		k        *Conteiner
		montagem string
		bin      []ArquivoDeCamada
		temp     int
	}
	grupos := map[string]*grupo{}
	var ordem []string
	for _, a := range arqs {
		if a.Tipo != "arquivo" || !(a.ELF || (a.Executavel && a.Script)) {
			continue
		}
		emTemp := temPrefixo(a.Caminho, pastasTemporarias) || strings.Contains(a.Caminho, "/.")
		if !(emTemp || a.ELF && a.Executavel || temPrefixo(a.Caminho, pastasDeBinarios)) {
			continue
		}
		g := grupos[a.Camada]
		if g == nil {
			g = &grupo{k: conteinerDaCamada(a, cs), montagem: a.Montagem}
			grupos[a.Camada] = g
			ordem = append(ordem, a.Camada)
		}
		g.bin = append(g.bin, a)
		if emTemp {
			g.temp++
		}
	}
	var as []Achado
	for _, cam := range ordem {
		g := grupos[cam]
		nome, imagem, arq := "camada "+cam, "", arqCamadas
		sistema := false
		if g.k != nil {
			nome, imagem = g.k.Nome, g.k.Imagem
			if g.k.Pod != "" {
				nome = g.k.EspacoK8s + "/" + g.k.Pod + "/" + g.k.Nome
			}
			sistema = doSistemaDoCluster(*g.k)
		}
		sort.SliceStable(g.bin, func(i, j int) bool {
			ti, tj := temPrefixo(g.bin[i].Caminho, pastasTemporarias), temPrefixo(g.bin[j].Caminho, pastasTemporarias)
			return ti && !tj
		})
		sev, onde := Media, "nas pastas de programas"
		if g.temp > 0 {
			sev, onde = Alta, "em pasta temporária ou oculta"
		}
		if sistema {
			sev = Baixa
		}
		titulo := fmt.Sprintf("Programa que não veio da imagem no contêiner %s: %d arquivo(s), %s", nome, len(g.bin), onde)
		a := novo("lnx.conteiner.binario_novo", sev, "execucao", "T1105", titulo,
			"A camada gravável do contêiner (o que foi criado depois de ele iniciar) tem arquivos executáveis que não fazem parte da imagem. Contêiner costuma ser imutável: programa novo em execução costuma ser ferramenta baixada por quem invadiu a aplicação (minerador, shell reverso, scanner) ou pacote instalado à mão. Em pasta temporária ou oculta o indício é mais forte.",
			"Confira os arquivos pelo SHA-256 (o pacote de amostras traz uma cópia). Se a origem não for conhecida, preserve o contêiner antes de reiniciá-lo: reiniciar apaga a camada gravável.")
		for i, b := range g.bin {
			if i >= maxBinariosNoAchado {
				a = a.com(arq, fmt.Sprintf("... e mais %d", len(g.bin)-i))
				break
			}
			tipo := "ELF"
			if !b.ELF {
				tipo = "script"
			}
			a = a.com(arq, fmt.Sprintf("%s %s %s %d bytes modificado %s sha256 %s (imagem %s)", b.Caminho, tipo, b.Modo, b.Bytes, b.Modificado, b.SHA256, imagem)).
				arq(path.Join(b.Camada, b.Caminho))
		}
		as = append(as, a.chave("conteiner.binario|"+nome+"|"+imagem))
	}
	return as
}

// regrasDeIsolamento acusa o processo que está no grupo de controle de um
// contêiner e no espaço de montagem da máquina: nasceu dentro do contêiner e
// saiu do isolamento (nsenter, setns). Um contêiner nunca roda no espaço de
// montagem da máquina, nem o privilegiado.
func regrasDeIsolamento(iso map[int]isolamento, procs map[int][3]string, cs []Conteiner) []Achado {
	raiz, ok := iso[1]
	if !ok || raiz.NS["mnt"] == "" {
		return nil
	}
	var pids []int
	for pid := range iso {
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	porConteiner := map[string][]int{}
	var ordem []string
	for _, pid := range pids {
		p := iso[pid]
		id := conteinerDoCgroup(p.Cgroup)
		if id == "" || pid == 1 || p.NS["mnt"] == "" || p.NS["mnt"] != raiz.NS["mnt"] {
			continue
		}
		// a própria máquina dentro de um contêiner (nó de laboratório): o PID 1 está no mesmo grupo
		if conteinerDoCgroup(raiz.Cgroup) == id {
			continue
		}
		if _, visto := porConteiner[id]; !visto {
			ordem = append(ordem, id)
		}
		porConteiner[id] = append(porConteiner[id], pid)
	}
	var as []Achado
	for _, id := range ordem {
		nome, imagem := resumirID(id), ""
		for _, k := range cs {
			if k.idCompleto == id {
				nome, imagem = k.Nome, k.Imagem
				if k.Pod != "" {
					nome = k.EspacoK8s + "/" + k.Pod + "/" + k.Nome
				}
			}
		}
		a := novo("lnx.conteiner.fuga", Critica, "privilegios", "T1611", fmt.Sprintf("Processo de contêiner rodando fora do isolamento: %s (%d processo(s))", nome, len(porConteiner[id])),
			"Há processo que pertence ao grupo de controle de um contêiner, ou seja, nasceu dentro dele, mas está no espaço de montagem da máquina hospedeira: enxerga e altera os arquivos da máquina como se não houvesse contêiner. É o resultado de uma fuga de contêiner (por exemplo, nsenter a partir de um contêiner privilegiado que vê os processos da máquina).",
			"Trate a máquina hospedeira como comprometida, não só o contêiner. Preserve o contêiner e a imagem, e levante o que esses processos fizeram (linha do tempo, auditd).")
		for i, pid := range porConteiner[id] {
			if i >= 8 {
				a = a.com(arqIsolamento, fmt.Sprintf("... e mais %d", len(porConteiner[id])-i))
				break
			}
			p := procs[pid]
			a = a.com(arqIsolamento, fmt.Sprintf("PID %d %s %s linha de comando %q; grupo %s; espaço de montagem %s, o mesmo do PID 1 (imagem %s)", pid, p[0], p[1], resumir(p[2], 200), iso[pid].Cgroup, iso[pid].NS["mnt"], imagem))
		}
		as = append(as, a.chave("conteiner.fuga|"+nome))
	}
	return as
}
