package analysis

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/auditd"
	"github.com/DanielDz21/pentefino-forense/internal/artefatos/utmp"
)

// Sessao é um registro de wtmp (logins, logouts, inicializações) ou de btmp
// (tentativas de login que falharam).
type Sessao struct {
	Horario  time.Time `json:"horario_utc"`
	Tipo     string    `json:"tipo"`
	Usuario  string    `json:"usuario"`
	Terminal string    `json:"terminal"`
	Origem   string    `json:"origem,omitempty"`
	Endereco string    `json:"endereco,omitempty"`
	PID      int32     `json:"pid"`
	Arquivo  string    `json:"arquivo"`
}

// ExecAuditada é uma execução de programa (execve) registrada pelo auditd.
type ExecAuditada struct {
	Horario   time.Time `json:"horario_utc"`
	Serial    uint64    `json:"serial"`
	PID       string    `json:"pid"`
	PPID      string    `json:"ppid"`
	UID       string    `json:"uid"`
	AUID      string    `json:"auid"` // conta que fez o login original, mesmo depois de sudo ou su
	Programa  string    `json:"programa"`
	Comando   string    `json:"comando"`
	Pasta     string    `json:"pasta,omitempty"`
	Terminal  string    `json:"terminal,omitempty"`
	Sucesso   string    `json:"sucesso"`
	ChaveRegr string    `json:"chave_da_regra,omitempty"`
	Arquivo   string    `json:"arquivo"`
}

// Conteiner resume um contêiner a partir do "inspect" do runtime (Docker,
// Podman, ou containerd e CRI-O pelo crictl).
type Conteiner struct {
	ID           string    `json:"id"`
	Origem       string    `json:"runtime,omitempty"`
	Pod          string    `json:"pod,omitempty"`
	EspacoK8s    string    `json:"espaco_k8s,omitempty"`
	Nome         string    `json:"nome"`
	Imagem       string    `json:"imagem"`
	Comando      string    `json:"comando"`
	Estado       string    `json:"estado"`
	Criado       time.Time `json:"criado_utc"`
	Iniciado     time.Time `json:"iniciado_utc"`
	Privilegiado bool      `json:"privilegiado"`
	Rede         string    `json:"rede,omitempty"`
	PID          string    `json:"espaco_de_pid,omitempty"`
	Montagens    []string  `json:"montagens,omitempty"`
	Capacidades  []string  `json:"capacidades,omitempty"`

	idCompleto string // identificação inteira, como aparece no cgroup e nas montagens
	camada     string // pasta da camada gravável, quando o inspect informa
	raiz       string // ponto de montagem da raiz do contêiner, quando o inspect informa
	arquivo    string // artefato da coleta de onde veio
}

// ArtefatosLinux reúne o que a análise interpretou dos registros do Linux.
type ArtefatosLinux struct {
	Sessoes      []Sessao       `json:"-"` // sessoes.csv
	Logins       int            `json:"logins"`
	LoginsFalhos int            `json:"logins_falhos"`
	Execucoes    []ExecAuditada `json:"-"` // auditd_execucoes.csv
	EventosAudit int            `json:"eventos_de_auditoria"`
	Conteineres  []Conteiner    `json:"conteineres,omitempty"`
	// camadas graváveis de contêiner examinadas e arquivos achados nelas
	K8s                *ResumoK8s `json:"kubernetes,omitempty"`
	CamadasGravaveis   int        `json:"camadas_gravaveis,omitempty"`
	ArquivosNasCamadas int        `json:"arquivos_nas_camadas,omitempty"`
	TemBodyfile        bool       `json:"bodyfile"`
}

const (
	maxSessoesNaLinha = 5000
	maxExecAuditadas  = 500000
	arqBodyfile       = "arquivos/bodyfile.txt"
	arqDockerInspect  = "docker/inspecao.json"
	arqPodmanInspect  = "podman/inspecao.json"
)

// abrirTalvezGz abre um arquivo da coleta e descompacta os .gz do logrotate.
func abrirTalvezGz(c *Coleta, nome string) (io.ReadCloser, error) {
	f, err := c.AbrirFluxo(nome)
	if err != nil || !strings.HasSuffix(nome, ".gz") {
		return f, err
	}
	z, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{z, f}, nil
}

// artefatosLinux lê wtmp, btmp, o log do auditd e o inventário do Docker.
func artefatosLinux(c *Coleta) (*ArtefatosLinux, []Achado, []Evento, []string) {
	al := &ArtefatosLinux{TemBodyfile: c.Existe(arqBodyfile)}
	var as []Achado
	var linha []Evento
	var avisos []string

	// Sessões: wtmp (e rotações) e btmp.
	for _, g := range []string{"arquivos/var/log/wtmp*", "arquivos/var/log/btmp*"} {
		for _, arq := range c.Arquivos(g) {
			f, err := abrirTalvezGz(c, arq)
			if err != nil {
				continue
			}
			falha := strings.Contains(path.Base(arq), "btmp")
			_, _ = utmp.Ler(f, func(r utmp.Registro) error {
				tipo := r.TipoNome
				switch {
				case falha:
					tipo = "login com falha"
					al.LoginsFalhos++
				case r.Tipo == utmp.Sessao:
					tipo = "login"
					al.Logins++
				case r.Tipo == utmp.Encerrada:
					tipo = "logout"
				case r.Tipo == utmp.Boot || r.Tipo == utmp.NivelExec || r.Tipo == utmp.RelogioNovo || r.Tipo == utmp.RelogioVelho:
				default:
					return nil // processos do init e do getty não interessam
				}
				al.Sessoes = append(al.Sessoes, Sessao{Horario: r.Horario, Tipo: tipo, Usuario: r.Usuario, Terminal: r.Terminal, Origem: r.Origem,
					Endereco: r.Endereco, PID: r.PID, Arquivo: arq})
				return nil
			})
			f.Close()
		}
	}
	sort.SliceStable(al.Sessoes, func(i, j int) bool { return al.Sessoes[i].Horario.Before(al.Sessoes[j].Horario) })
	ini := 0
	if len(al.Sessoes) > maxSessoesNaLinha {
		ini = len(al.Sessoes) - maxSessoesNaLinha
	}
	for _, s := range al.Sessoes[ini:] {
		if s.Horario.IsZero() || s.Tipo == "logout" {
			continue
		}
		de := s.Endereco
		if de == "" {
			de = s.Origem
		}
		desc := s.Usuario + " em " + s.Terminal
		if de != "" {
			desc += " a partir de " + de
		}
		if s.Tipo != "login" && s.Tipo != "login com falha" {
			desc = strings.TrimSpace(s.Origem)
		}
		fonte := "wtmp"
		if s.Tipo == "login com falha" {
			fonte = "btmp"
		}
		linha = append(linha, Evento{Horario: s.Horario, Fonte: fonte, Tipo: s.Tipo, Descricao: resumir(desc, 300), Arquivo: s.Arquivo,
			Campos: campos("usuario", s.Usuario, "terminal", s.Terminal, "ip", s.Endereco, "origem", s.Origem, "pid", fmt.Sprint(s.PID))})
	}

	// auditd: execuções e autenticações.
	suspeitos := 0
	for _, arq := range c.Arquivos("arquivos/var/log/audit/audit.log*") {
		f, err := abrirTalvezGz(c, arq)
		if err != nil {
			continue
		}
		n, _, err := auditd.Ler(f, func(e auditd.Evento) error {
			tipo := e.Registros[0].Tipo
			switch tipo {
			case "USER_LOGIN", "USER_AUTH", "USER_START", "USER_CMD", "ADD_USER", "DEL_USER", "ADD_GROUP", "USER_MGMT", "USER_CHAUTHTOK":
				if tipo == "USER_START" || (tipo == "USER_AUTH" && e.Campo("", "res") == "success") {
					return nil // repetem o USER_LOGIN
				}
				conta := e.Campo("", "acct")
				if conta == "" {
					conta = "id " + e.Campo("", "id")
				}
				desc := fmt.Sprintf("%s: conta %s, %s, origem %s, resultado %s", tipo, conta, e.Campo("", "exe"), e.Campo("", "addr"), e.Campo("", "res"))
				if cmd := e.Campo("", "cmd"); cmd != "" {
					desc += ", comando " + cmd
				}
				linha = append(linha, Evento{Horario: e.Horario, Fonte: "auditd", Tipo: "autenticação ou conta", Descricao: resumir(desc, 400), Arquivo: arq,
					Campos: campos("usuario", e.Campo("", "acct"), "ip", e.Campo("", "addr"), "caminho", e.Campo("", "exe"), "resultado", e.Campo("", "res"), "acao", tipo)})
				return nil
			}
			if e.Campo("SYSCALL", "syscall") != "59" && e.Campo("SYSCALL", "syscall") != "322" && e.Campo("EXECVE", "argc") == "" {
				return nil
			}
			x := ExecAuditada{Horario: e.Horario, Serial: e.Serial, PID: e.Campo("SYSCALL", "pid"), PPID: e.Campo("SYSCALL", "ppid"),
				UID: e.Campo("SYSCALL", "uid"), AUID: e.Campo("SYSCALL", "auid"), Programa: e.Campo("SYSCALL", "exe"), Comando: e.LinhaDeComando(),
				Pasta: e.Campo("CWD", "cwd"), Terminal: e.Campo("SYSCALL", "tty"), Sucesso: e.Campo("SYSCALL", "success"), ChaveRegr: e.Campo("SYSCALL", "key"), Arquivo: arq}
			if x.ChaveRegr == "(null)" {
				x.ChaveRegr = ""
			}
			if len(al.Execucoes) < maxExecAuditadas {
				al.Execucoes = append(al.Execucoes, x)
			}
			if pp, ok := casar(padroesCmdLinux, x.Comando); ok {
				suspeitos++
				linha = append(linha, Evento{Horario: x.Horario, Fonte: "auditd", Tipo: "comando suspeito", Descricao: resumir(x.Comando, 400), Arquivo: arq,
					Destaque: true, Nivel: min(pp.sev, Alta).String(),
					Campos: campos("comando", x.Comando, "caminho", x.Programa, "pid", x.PID, "ppid", x.PPID, "uid", x.UID, "auid", x.AUID, "terminal", x.Terminal, "tecnica", pp.tecnica)})
				if suspeitos <= 40 {
					as = append(as, novo("lnx.auditd.comando", min(pp.sev, Alta), pp.categoria, pp.tecnica, "Comando suspeito registrado pelo auditd: "+resumir(x.Comando, 70),
						"O log de auditoria do kernel registrou a execução de um comando que indica "+pp.motivo+". Diferente do histórico do shell, este registro não pode ser apagado pelo usuário comum e traz a conta do login original (auid).",
						"Reconstrua a sessão pelo auid e pelo terminal no arquivo auditd_execucoes.csv e verifique o que foi executado antes e depois.").
						com(arq, fmt.Sprintf("%s serial %d: uid %s auid %s pid %s ppid %s exe %s cwd %s | %s", x.Horario.Format("2006-01-02 15:04:05Z"), x.Serial,
							x.UID, x.AUID, x.PID, x.PPID, x.Programa, x.Pasta, x.Comando)).
						em(x.Horario).chave("auditd|"+strings.ToLower(x.Comando)))
				}
			}
			return nil
		})
		f.Close()
		al.EventosAudit += n
		if err != nil {
			avisos = append(avisos, fmt.Sprintf("Log de auditoria %s lido só em parte: %v", arq, err))
		}
	}
	sort.SliceStable(al.Execucoes, func(i, j int) bool { return al.Execucoes[i].Horario.Before(al.Execucoes[j].Horario) })

	// Contêineres: Docker, Podman e o runtime do Kubernetes.
	var cs []Conteiner
	for _, fonte := range []struct{ arq, origem string }{{arqDockerInspect, "docker"}, {arqPodmanInspect, "podman"}} {
		lidos, err := conteineresDocker(c.Ler(fonte.arq))
		if err != nil {
			avisos = append(avisos, "Inventário de contêineres ("+fonte.arq+") não pôde ser interpretado por inteiro: "+err.Error())
		}
		for i := range lidos {
			lidos[i].Origem, lidos[i].arquivo = fonte.origem, fonte.arq
		}
		cs = append(cs, lidos...)
	}
	cri, err := conteineresCRI(c.Ler(arqCRIInspecao))
	if err != nil {
		avisos = append(avisos, "Inventário de contêineres do runtime ("+arqCRIInspecao+") não pôde ser interpretado por inteiro: "+err.Error())
	}
	cs = append(cs, cri...)
	al.Conteineres = cs
	k8s, asK8s, linhaK8s, avisosK8s := auditoriaK8s(c)
	k8s.ConteineresDoNo = len(cri)
	nEstaticos, asEstaticos, avisosEstaticos := manifestosEstaticos(c)
	k8s.PodsEstaticos = nEstaticos
	as = append(append(append(as, asK8s...), asEstaticos...), kubeletAberto(c)...)
	linha = append(linha, linhaK8s...)
	avisos = append(append(avisos, avisosK8s...), avisosEstaticos...)
	if k8s != (ResumoK8s{}) {
		al.K8s = &k8s
	}
	for _, k := range cs {
		if !k.Criado.IsZero() {
			linha = append(linha, Evento{Horario: k.Criado, Fonte: "docker", Tipo: "contêiner criado", Descricao: resumir(k.Nome+" ("+k.Imagem+") "+k.Comando, 300), Arquivo: k.arquivo})
		}
	}
	as = append(as, regrasDeConfiguracao(cs)...)
	camadas, nCamadas, cortada, err := lerCamadas(c)
	if err != nil {
		avisos = append(avisos, "Camada gravável dos contêineres lida só em parte: "+err.Error())
	}
	if cortada {
		avisos = append(avisos, "Camada gravável dos contêineres: a listagem de pelo menos um contêiner passou do limite e foi cortada; pode haver arquivo novo que não foi examinado.")
	}
	al.CamadasGravaveis, al.ArquivosNasCamadas = nCamadas, len(camadas)
	as = append(as, regrasDeCamada(camadas, cs)...)
	iso, err := lerIsolamento(c)
	if err != nil {
		avisos = append(avisos, "Isolamento dos processos não pôde ser lido: "+err.Error())
	}
	as = append(as, regrasDeIsolamento(iso, processosDaColeta(c), cs)...)
	if len(al.Sessoes) == 0 && al.EventosAudit == 0 && len(al.Conteineres) == 0 && !al.TemBodyfile && al.K8s == nil && al.CamadasGravaveis == 0 {
		return nil, as, linha, avisos
	}
	return al, as, linha, avisos
}

// conteineresDocker interpreta a saída de "docker inspect" (uma ou mais
// listas JSON, uma por chamada).
func conteineresDocker(dados []byte) ([]Conteiner, error) {
	if len(strings.TrimSpace(string(dados))) == 0 {
		return nil, nil
	}
	type bruto struct {
		ID      string   `json:"Id"`
		Name    string   `json:"Name"`
		Created string   `json:"Created"`
		Path    string   `json:"Path"`
		Args    []string `json:"Args"`
		State   struct {
			Status    string `json:"Status"`
			StartedAt string `json:"StartedAt"`
		} `json:"State"`
		Config struct {
			Image string `json:"Image"`
		} `json:"Config"`
		ImageName   string `json:"ImageName"` // Podman
		GraphDriver struct {
			Data struct {
				UpperDir  string `json:"UpperDir"`
				MergedDir string `json:"MergedDir"`
			} `json:"Data"`
		} `json:"GraphDriver"`
		HostConfig struct {
			Privileged  bool     `json:"Privileged"`
			NetworkMode string   `json:"NetworkMode"`
			PidMode     string   `json:"PidMode"`
			CapAdd      []string `json:"CapAdd"`
			Binds       []string `json:"Binds"`
		} `json:"HostConfig"`
		Mounts []struct {
			Type        string `json:"Type"`
			Source      string `json:"Source"`
			Destination string `json:"Destination"`
		} `json:"Mounts"`
	}
	var out []Conteiner
	dec := json.NewDecoder(strings.NewReader(string(dados)))
	for {
		var lista []bruto
		if err := dec.Decode(&lista); err == io.EOF {
			break
		} else if err != nil {
			return out, err
		}
		for _, b := range lista {
			k := Conteiner{ID: resumirID(b.ID), Nome: strings.TrimPrefix(b.Name, "/"), Imagem: b.Config.Image, Comando: strings.TrimSpace(b.Path + " " + strings.Join(b.Args, " ")),
				Estado: b.State.Status, Privilegiado: b.HostConfig.Privileged, Rede: b.HostConfig.NetworkMode, PID: b.HostConfig.PidMode, Capacidades: b.HostConfig.CapAdd,
				idCompleto: b.ID, camada: b.GraphDriver.Data.UpperDir, raiz: b.GraphDriver.Data.MergedDir}
			if k.Imagem == "" {
				k.Imagem = b.ImageName
			}
			k.Criado, _ = time.Parse(time.RFC3339Nano, b.Created)
			k.Iniciado, _ = time.Parse(time.RFC3339Nano, b.State.StartedAt)
			if k.Iniciado.Year() < 1971 {
				k.Iniciado = time.Time{}
			}
			k.Criado, k.Iniciado = k.Criado.UTC(), k.Iniciado.UTC()
			visto := map[string]bool{}
			for _, m := range b.Mounts {
				if m.Type == "bind" {
					s := m.Source + " -> " + m.Destination
					visto[s] = true
					k.Montagens = append(k.Montagens, s)
				}
			}
			// contêiner criado e nunca iniciado ainda não tem Mounts resolvido
			for _, bd := range b.HostConfig.Binds {
				p := strings.SplitN(bd, ":", 3)
				if len(p) >= 2 && strings.HasPrefix(p[0], "/") && !visto[p[0]+" -> "+p[1]] {
					k.Montagens = append(k.Montagens, p[0]+" -> "+p[1])
				}
			}
			out = append(out, k)
		}
	}
	return out, nil
}

func resumirID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
