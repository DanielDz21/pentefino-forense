package analysis

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Nó de Kubernetes: contêineres vistos pelo runtime (crictl), manifestos de
// pods estáticos, configuração do kubelet e log de auditoria do servidor da
// API. Tudo lido de arquivos da coleta do nó; nada consulta o cluster.

const (
	arqCRIInspecao = "cri/inspecao.json"

	maxEventosDeAuditoria = 3000000
	maxManifesto          = 1 << 20
	minNegadosEmSerie     = 20
	minSegredosLidos      = 10
)

var (
	padroesManifestos = []string{"arquivos/etc/kubernetes/manifests/*", "arquivos/var/lib/rancher/k3s/agent/pod-manifests/*", "arquivos/var/lib/rancher/rke2/agent/pod-manifests/*"}
	padroesKubelet    = []string{"arquivos/var/lib/kubelet/config.yaml"}
	padroesAuditoria  = []string{"arquivos/var/log/kubernetes/audit/*", "arquivos/var/log/kubernetes/audit.log*", "arquivos/var/log/kube-apiserver/audit*", "arquivos/var/lib/rancher/k3s/server/logs/audit*", "arquivos/var/lib/rancher/rke2/server/logs/audit*"}
	// componentes do plano de controle que o kubeadm, o k3s e o rke2 põem como pod estático
	componentesDoPlano = []string{"etcd", "kube-apiserver", "kube-controller-manager", "kube-scheduler", "kube-proxy", "cloud-controller-manager", "kube-vip"}
)

// ResumoK8s é o que a análise leu do nó de Kubernetes.
type ResumoK8s struct {
	PodsEstaticos     int  `json:"pods_estaticos,omitempty"`
	EventosAuditoria  int  `json:"eventos_de_auditoria,omitempty"`
	ExecucoesEmPod    int  `json:"execucoes_em_pod,omitempty"`
	ConteineresDoNo   int  `json:"conteineres_do_runtime,omitempty"`
	AuditoriaPresente bool `json:"log_de_auditoria"`
}

// conteineresCRI interpreta a saída de "crictl inspect" (um objeto JSON por
// contêiner, um depois do outro).
func conteineresCRI(dados []byte) ([]Conteiner, error) {
	if len(bytes.TrimSpace(dados)) == 0 {
		return nil, nil
	}
	type bruto struct {
		Status struct {
			ID       string `json:"id"`
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			State     string `json:"state"`
			CreatedAt string `json:"createdAt"`
			StartedAt string `json:"startedAt"`
			Image     struct {
				Image string `json:"image"`
			} `json:"image"`
			Labels map[string]string `json:"labels"`
			Mounts []struct {
				ContainerPath string `json:"containerPath"`
				HostPath      string `json:"hostPath"`
			} `json:"mounts"`
		} `json:"status"`
		Info struct {
			Config struct {
				Image struct {
					Usuario string `json:"user_specified_image"`
				} `json:"image"`
				Linux struct {
					SecurityContext struct {
						Privileged bool `json:"privileged"`
						Namespaces struct {
							Network int `json:"network"`
							PID     int `json:"pid"`
						} `json:"namespace_options"`
						Capabilities struct {
							Add []string `json:"add_capabilities"`
						} `json:"capabilities"`
					} `json:"security_context"`
				} `json:"linux"`
			} `json:"config"`
			RuntimeSpec struct {
				Process struct {
					Args []string `json:"args"`
				} `json:"process"`
			} `json:"runtimeSpec"`
		} `json:"info"`
	}
	var out []Conteiner
	dec := json.NewDecoder(bytes.NewReader(dados))
	for {
		var b bruto
		if err := dec.Decode(&b); err == io.EOF {
			break
		} else if err != nil {
			return out, err
		}
		if b.Status.ID == "" {
			continue
		}
		sc := b.Info.Config.Linux.SecurityContext
		k := Conteiner{ID: resumirID(b.Status.ID), idCompleto: b.Status.ID, Origem: "cri", Nome: b.Status.Metadata.Name,
			Pod: b.Status.Labels["io.kubernetes.pod.name"], EspacoK8s: b.Status.Labels["io.kubernetes.pod.namespace"],
			Imagem: b.Info.Config.Image.Usuario, Comando: strings.Join(b.Info.RuntimeSpec.Process.Args, " "),
			Estado: strings.ToLower(strings.TrimPrefix(b.Status.State, "CONTAINER_")), Privilegiado: sc.Privileged,
			Capacidades: sc.Capabilities.Add, arquivo: arqCRIInspecao}
		if k.Imagem == "" {
			k.Imagem = b.Status.Image.Image
		}
		// 2 é NODE na API do runtime: o espaço da máquina
		if sc.Namespaces.PID == 2 {
			k.PID = "host"
		}
		if sc.Namespaces.Network == 2 {
			k.Rede = "host"
		}
		k.Criado, _ = time.Parse(time.RFC3339Nano, b.Status.CreatedAt)
		k.Iniciado, _ = time.Parse(time.RFC3339Nano, b.Status.StartedAt)
		if k.Iniciado.Year() < 1971 {
			k.Iniciado = time.Time{}
		}
		k.Criado, k.Iniciado = k.Criado.UTC(), k.Iniciado.UTC()
		for _, m := range b.Status.Mounts {
			// os volumes que o kubelet monta para o pod (configmap, segredo, hosts) não são pasta da máquina escolhida no manifesto
			if m.HostPath == "" || strings.HasPrefix(m.HostPath, "/var/lib/kubelet/pods/") {
				continue
			}
			k.Montagens = append(k.Montagens, m.HostPath+" -> "+m.ContainerPath)
		}
		out = append(out, k)
	}
	return out, nil
}

// podDoManifesto é o que as regras olham num manifesto de pod.
type podDoManifesto struct {
	Kind     string `yaml:"kind" json:"kind"`
	Metadata struct {
		Name      string `yaml:"name" json:"name"`
		Namespace string `yaml:"namespace" json:"namespace"`
	} `yaml:"metadata" json:"metadata"`
	Spec struct {
		HostNetwork bool `yaml:"hostNetwork" json:"hostNetwork"`
		HostPID     bool `yaml:"hostPID" json:"hostPID"`
		HostIPC     bool `yaml:"hostIPC" json:"hostIPC"`
		Containers  []struct {
			Name            string   `yaml:"name" json:"name"`
			Image           string   `yaml:"image" json:"image"`
			Command         []string `yaml:"command" json:"command"`
			Args            []string `yaml:"args" json:"args"`
			SecurityContext struct {
				Privileged   bool `yaml:"privileged" json:"privileged"`
				Capabilities struct {
					Add []string `yaml:"add" json:"add"`
				} `yaml:"capabilities" json:"capabilities"`
			} `yaml:"securityContext" json:"securityContext"`
		} `yaml:"containers" json:"containers"`
		Volumes []struct {
			HostPath struct {
				Path string `yaml:"path" json:"path"`
			} `yaml:"hostPath" json:"hostPath"`
		} `yaml:"volumes" json:"volumes"`
	} `yaml:"spec" json:"spec"`
}

// riscos resume o que o pod pede da máquina. grave diz se algum deles dá o
// controle da máquina hospedeira.
func (p podDoManifesto) riscos() (lista []string, grave bool) {
	for _, c := range p.Spec.Containers {
		if c.SecurityContext.Privileged {
			lista, grave = append(lista, "contêiner "+c.Name+" privilegiado"), true
		}
		for _, cp := range c.SecurityContext.Capabilities.Add {
			if d := capacidadesDeRisco[strings.TrimPrefix(strings.ToUpper(cp), "CAP_")]; d != "" {
				lista, grave = append(lista, "capacidade "+cp), true
			}
		}
	}
	if p.Spec.HostPID {
		lista, grave = append(lista, "processos da máquina (hostPID)"), true
	}
	if p.Spec.HostNetwork {
		lista = append(lista, "rede da máquina (hostNetwork)")
	}
	for _, v := range p.Spec.Volumes {
		h := v.HostPath.Path
		if h == "" {
			continue
		}
		sensivel := h == "/"
		for _, s := range caminhosSensiveis {
			sensivel = sensivel || path.Clean(h) == s
		}
		for _, s := range soquetesDeRuntime {
			sensivel = sensivel || strings.HasSuffix(h, "/"+s)
		}
		if sensivel {
			lista, grave = append(lista, "pasta da máquina "+h), true
		}
	}
	return lista, grave
}

func (p podDoManifesto) imagens() string {
	var out []string
	for _, c := range p.Spec.Containers {
		out = append(out, c.Image)
	}
	return strings.Join(out, ", ")
}

// componenteConhecido diz se o pod estático é um componente do plano de
// controle: o nome é o do componente e a imagem tem o nome dele.
func (p podDoManifesto) componenteConhecido() bool {
	for _, comp := range componentesDoPlano {
		if p.Metadata.Name != comp || len(p.Spec.Containers) == 0 {
			continue
		}
		for _, c := range p.Spec.Containers {
			img := c.Image
			if i := strings.LastIndexByte(img, '/'); i >= 0 {
				img = img[i+1:]
			}
			if !strings.HasPrefix(img, comp) {
				return false
			}
		}
		return true
	}
	return false
}

func manifestosEstaticos(c *Coleta) (n int, as []Achado, avisos []string) {
	for _, padrao := range padroesManifestos {
		for _, arq := range c.Arquivos(padrao) {
			dados := c.Ler(arq)
			if len(dados) == 0 || len(dados) > maxManifesto {
				continue
			}
			dec := yaml.NewDecoder(bytes.NewReader(dados))
			for docs := 0; docs < 64; docs++ {
				var p podDoManifesto
				if err := dec.Decode(&p); err == io.EOF {
					break
				} else if err != nil {
					avisos = append(avisos, "Manifesto de pod estático que não pôde ser lido: "+arq+" ("+resumir(err.Error(), 120)+"). O kubelet também o recusa, mas confira o conteúdo.")
					break
				}
				if p.Kind != "Pod" {
					continue
				}
				n++
				if p.componenteConhecido() {
					continue
				}
				riscos, grave := p.riscos()
				sev, extra := Media, ""
				if grave {
					sev = Alta
				}
				if len(riscos) > 0 {
					extra = " Ele pede: " + strings.Join(riscos, "; ") + "."
				}
				var cmd []string
				for _, k := range p.Spec.Containers {
					cmd = append(cmd, strings.Join(append(k.Command, k.Args...), " "))
				}
				as = append(as, novo("lnx.k8s.pod_estatico", sev, "persistencia", "T1543", "Pod estático fora dos componentes do Kubernetes: "+p.Metadata.Name,
					"O kubelet executa todo manifesto que estiver na pasta de pods estáticos do nó, sem passar pelo servidor da API: não há controle de acesso, e o pod volta sozinho se for apagado pelo cluster. Fora os componentes do plano de controle, é raro haver algo ali; é um lugar conhecido de persistência para quem conseguiu escrever no nó."+extra,
					"Confirme com quem administra o cluster se o manifesto é conhecido. Se não for, preserve o arquivo e o contêiner antes de remover.").
					com(arq, fmt.Sprintf("pod %s espaço %s imagem %s comando %q", p.Metadata.Name, p.Metadata.Namespace, p.imagens(), strings.Join(cmd, " | "))).
					arq("/"+strings.TrimPrefix(arq, "arquivos/")).chave("k8s.estatico|"+p.Metadata.Name+"|"+p.imagens()))
			}
		}
	}
	return n, as, avisos
}

func kubeletAberto(c *Coleta) []Achado {
	var as []Achado
	for _, padrao := range padroesKubelet {
		for _, arq := range c.Arquivos(padrao) {
			var cfg struct {
				Authentication struct {
					Anonymous struct {
						Enabled *bool `yaml:"enabled"`
					} `yaml:"anonymous"`
				} `yaml:"authentication"`
				Authorization struct {
					Mode string `yaml:"mode"`
				} `yaml:"authorization"`
				ReadOnlyPort int `yaml:"readOnlyPort"`
			}
			dados := c.Ler(arq)
			if len(dados) > maxManifesto || yaml.Unmarshal(dados, &cfg) != nil {
				continue
			}
			anonimo := cfg.Authentication.Anonymous.Enabled != nil && *cfg.Authentication.Anonymous.Enabled
			semAutorizacao := cfg.Authorization.Mode == "AlwaysAllow"
			trecho := fmt.Sprintf("authentication.anonymous.enabled=%v authorization.mode=%s readOnlyPort=%d", anonimo, cfg.Authorization.Mode, cfg.ReadOnlyPort)
			switch {
			case anonimo && semAutorizacao:
				as = append(as, novo("lnx.k8s.kubelet_aberto", Alta, "privilegios", "T1609", "Kubelet aceita comandos sem autenticação",
					"A configuração do kubelet permite acesso anônimo e autoriza qualquer pedido. Quem alcança a porta do kubelet (10250) pode executar comandos em qualquer contêiner do nó e ler os segredos montados neles, sem credencial.",
					"Confirme se a porta 10250 é alcançável de fora do cluster. Corrija a configuração (anonymous.enabled: false, authorization.mode: Webhook) e trate os segredos do nó como expostos.").
					com(arq, trecho).chave("k8s.kubelet|aberto"))
			case anonimo || semAutorizacao:
				as = append(as, novo("lnx.k8s.kubelet_aberto", Media, "privilegios", "T1609", "Kubelet com autenticação ou autorização frouxa",
					"A configuração do kubelet permite acesso anônimo ou autoriza qualquer pedido autenticado. Sozinho não dá acesso livre, mas reduz a proteção da porta do kubelet (10250).",
					"Corrija a configuração (anonymous.enabled: false, authorization.mode: Webhook).").
					com(arq, trecho).chave("k8s.kubelet|frouxo"))
			case cfg.ReadOnlyPort > 0:
				as = append(as, novo("lnx.k8s.kubelet_aberto", Baixa, "descoberta", "T1613", "Kubelet com a porta de leitura sem autenticação ligada",
					"A porta de leitura do kubelet responde sem autenticação com a lista de pods do nó e a configuração deles, o que ajuda quem está mapeando o cluster.",
					"Desligue a porta (readOnlyPort: 0) se nada depender dela.").
					com(arq, trecho).chave("k8s.kubelet|leitura"))
			}
		}
	}
	return as
}

// eventoDeAuditoria é uma linha do log de auditoria do servidor da API.
type eventoDeAuditoria struct {
	Stage      string `json:"stage"`
	Verb       string `json:"verb"`
	RequestURI string `json:"requestURI"`
	User       struct {
		Username string   `json:"username"`
		Groups   []string `json:"groups"`
	} `json:"user"`
	SourceIPs []string `json:"sourceIPs"`
	UserAgent string   `json:"userAgent"`
	ObjectRef *struct {
		Resource    string `json:"resource"`
		Subresource string `json:"subresource"`
		Namespace   string `json:"namespace"`
		Name        string `json:"name"`
	} `json:"objectRef"`
	ResponseStatus struct {
		Code int `json:"code"`
	} `json:"responseStatus"`
	RequestObject json.RawMessage `json:"requestObject"`
	Horario       time.Time       `json:"requestReceivedTimestamp"`
}

func (e eventoDeAuditoria) origem() string {
	return fmt.Sprintf("usuário %s de %s com %s", e.User.Username, strings.Join(e.SourceIPs, ","), resumir(e.UserAgent, 60))
}

// doSistema diz se quem fez o pedido é um componente do próprio cluster.
func (e eventoDeAuditoria) doSistema() bool {
	u := e.User.Username
	return strings.HasPrefix(u, "system:serviceaccount:kube-system:") || strings.HasPrefix(u, "system:node:") ||
		strings.HasPrefix(u, "system:kube-") || u == "system:apiserver"
}

// auditoriaK8s lê o log de auditoria e aplica as regras.
func auditoriaK8s(c *Coleta) (res ResumoK8s, as []Achado, linha []Evento, avisos []string) {
	type chaveExec struct{ usuario, alvo string }
	execs := map[chaveExec][]eventoDeAuditoria{}
	var ordemExec []chaveExec
	negados := map[string]int{}
	primeiroNegado := map[string]eventoDeAuditoria{}
	segredos := map[string]map[string]bool{}
	listouSegredos := map[string]eventoDeAuditoria{}
	anonimo := map[string]eventoDeAuditoria{}
	nAnonimo := map[string]int{}
	visto := map[string]bool{}
	var arqs []string
	for _, p := range padroesAuditoria {
		for _, a := range c.Arquivos(p) {
			if !visto[a] {
				visto[a] = true
				arqs = append(arqs, a)
			}
		}
	}
	sort.Strings(arqs)
	ruins := 0
	for _, arq := range arqs {
		f, err := abrirTalvezGz(c, arq)
		if err != nil {
			avisos = append(avisos, "Log de auditoria do Kubernetes não pôde ser aberto: "+arq)
			continue
		}
		res.AuditoriaPresente = true
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<16), 8<<20)
		for sc.Scan() {
			if res.EventosAuditoria >= maxEventosDeAuditoria {
				avisos = append(avisos, fmt.Sprintf("Log de auditoria do Kubernetes: só os primeiros %d eventos foram examinados.", maxEventosDeAuditoria))
				break
			}
			var e eventoDeAuditoria
			if json.Unmarshal(sc.Bytes(), &e) != nil {
				ruins++
				continue
			}
			if e.Stage != "ResponseComplete" && e.Stage != "ResponseStarted" {
				continue
			}
			res.EventosAuditoria++
			cod := e.ResponseStatus.Code
			permitido := cod > 0 && cod < 400
			u := e.User.Username
			if cod == 403 && !e.doSistema() {
				if negados[u] == 0 {
					primeiroNegado[u] = e
				}
				negados[u]++
			}
			if u == "system:anonymous" && permitido && e.ObjectRef != nil && e.ObjectRef.Resource != "" {
				if nAnonimo[e.ObjectRef.Resource] == 0 {
					anonimo[e.ObjectRef.Resource] = e
				}
				nAnonimo[e.ObjectRef.Resource]++
			}
			o := e.ObjectRef
			if o == nil || !permitido {
				continue
			}
			switch {
			case o.Resource == "pods" && (o.Subresource == "exec" || o.Subresource == "attach") && e.Stage == "ResponseComplete":
				k := chaveExec{u, o.Namespace + "/" + o.Name}
				if len(execs[k]) == 0 {
					ordemExec = append(ordemExec, k)
				}
				execs[k] = append(execs[k], e)
				res.ExecucoesEmPod++
				linha = append(linha, Evento{Horario: e.Horario.UTC(), Fonte: "k8s", Tipo: "comando em pod", Descricao: resumir(o.Subresource+" em "+k.alvo+" por "+e.origem()+" "+comandoDoExec(e.RequestURI), 300), Arquivo: arq})
			case o.Resource == "pods" && o.Subresource == "" && e.Verb == "create" && len(e.RequestObject) > 0:
				var p podDoManifesto
				if json.Unmarshal(e.RequestObject, &p) != nil {
					break
				}
				riscos, grave := p.riscos()
				if !grave || (o.Namespace == "kube-system" && e.doSistema()) {
					break
				}
				nome := p.Metadata.Name
				if nome == "" {
					nome = o.Name
				}
				linha = append(linha, Evento{Horario: e.Horario.UTC(), Fonte: "k8s", Tipo: "pod com acesso à máquina criado", Descricao: resumir(o.Namespace+"/"+nome+" ("+p.imagens()+") por "+e.origem(), 300), Arquivo: arq})
				as = append(as, novo("lnx.k8s.pod_perigoso_criado", Alta, "privilegios", "T1610", "Pod com acesso à máquina hospedeira criado no cluster: "+o.Namespace+"/"+nome,
					"O log de auditoria registra a criação de um pod que pede acesso à máquina hospedeira: "+strings.Join(riscos, "; ")+". É o caminho mais comum para sair do cluster e tomar o nó: criar um pod privilegiado ou com a raiz da máquina montada.",
					"Confirme com quem administra o cluster se o pod é conhecido e de quem é a credencial que o criou. Se não for, trate a credencial como comprometida.").
					com(arq, fmt.Sprintf("%s create pods %s/%s imagem %s; %s", e.Horario.UTC().Format(time.RFC3339), o.Namespace, nome, p.imagens(), e.origem())).
					em(e.Horario.UTC()).chave("k8s.pod|"+o.Namespace+"/"+nome+"|"+u))
			case (o.Resource == "clusterrolebindings" || o.Resource == "rolebindings") && (e.Verb == "create" || e.Verb == "update" || e.Verb == "patch") && len(e.RequestObject) > 0:
				var b struct {
					Metadata struct {
						Name string `json:"name"`
					} `json:"metadata"`
					RoleRef struct {
						Name string `json:"name"`
					} `json:"roleRef"`
					Subjects []struct {
						Kind, Name, Namespace string
					} `json:"subjects"`
				}
				if json.Unmarshal(e.RequestObject, &b) != nil {
					break
				}
				var quem []string
				paraAnonimo := false
				for _, s := range b.Subjects {
					quem = append(quem, strings.TrimSpace(s.Kind+" "+s.Namespace+"/"+s.Name))
					paraAnonimo = paraAnonimo || s.Name == "system:anonymous" || s.Name == "system:unauthenticated"
				}
				admin := b.RoleRef.Name == "cluster-admin"
				// a instalação do cluster (kubeadm) cria os vínculos de administração iniciais
				if !(admin || paraAnonimo) || strings.HasPrefix(e.UserAgent, "kubeadm/") || e.doSistema() {
					break
				}
				titulo := "Papel de administrador do cluster concedido: " + b.Metadata.Name
				expl := "O log de auditoria registra um vínculo que dá o papel cluster-admin (controle total do cluster) a: " + strings.Join(quem, "; ") + ". Quem invade um cluster costuma criar um vínculo assim para uma conta de serviço própria, e garantir o acesso depois."
				if paraAnonimo {
					titulo = "Permissão concedida a quem não se autentica: " + b.Metadata.Name
					expl = "O log de auditoria registra um vínculo que dá o papel " + b.RoleRef.Name + " a usuários não autenticados (" + strings.Join(quem, "; ") + "). Qualquer um que alcance o servidor da API passa a ter essa permissão."
				}
				linha = append(linha, Evento{Horario: e.Horario.UTC(), Fonte: "k8s", Tipo: "permissão concedida", Descricao: resumir(b.Metadata.Name+": "+b.RoleRef.Name+" para "+strings.Join(quem, "; ")+" por "+e.origem(), 300), Arquivo: arq})
				as = append(as, novo("lnx.k8s.admin_concedido", Alta, "privilegios", "T1098", titulo, expl,
					"Confirme com quem administra o cluster. Se o vínculo não for conhecido, remova-o e troque as credenciais de quem o criou.").
					com(arq, fmt.Sprintf("%s %s %s %s: papel %s para %s; %s", e.Horario.UTC().Format(time.RFC3339), e.Verb, o.Resource, b.Metadata.Name, b.RoleRef.Name, strings.Join(quem, "; "), e.origem())).
					em(e.Horario.UTC()).chave("k8s.admin|"+b.Metadata.Name))
			case o.Resource == "secrets" && !e.doSistema() && !strings.HasPrefix(e.UserAgent, "kubeadm/"):
				if e.Verb == "list" {
					if _, ok := listouSegredos[u]; !ok {
						listouSegredos[u] = e
					}
				} else if e.Verb == "get" {
					if segredos[u] == nil {
						segredos[u] = map[string]bool{}
					}
					segredos[u][o.Namespace+"/"+o.Name] = true
				}
			}
		}
		f.Close()
	}
	if ruins > 0 {
		avisos = append(avisos, fmt.Sprintf("Log de auditoria do Kubernetes: %d linha(s) que não são JSON foram ignoradas.", ruins))
	}
	for _, k := range ordemExec {
		es := execs[k]
		a := novo("lnx.k8s.exec_em_pod", Media, "execucao", "T1609", fmt.Sprintf("Comando executado dentro de pod pelo servidor da API: %s (%d vez(es), usuário %s)", k.alvo, len(es), k.usuario),
			"O log de auditoria registra execução de comando (kubectl exec ou attach) dentro de um pod. É a forma usual de um administrador depurar, e também a de um invasor com credencial do cluster agir dentro das aplicações.",
			"Confirme com quem administra o cluster se as execuções são conhecidas, pelo usuário, pelo endereço de origem e pelo horário.")
		for i, e := range es {
			if i >= 6 {
				a = a.com(arqs[0], fmt.Sprintf("... e mais %d", len(es)-i))
				break
			}
			a = a.com(arqs[0], fmt.Sprintf("%s %s; %s; %s", e.Horario.UTC().Format(time.RFC3339), e.ObjectRef.Subresource, comandoDoExec(e.RequestURI), e.origem()))
		}
		as = append(as, a.em(es[0].Horario.UTC()).chave("k8s.exec|"+k.usuario+"|"+k.alvo))
	}
	usuarios := func(m map[string]eventoDeAuditoria) []string {
		var out []string
		for u := range m {
			out = append(out, u)
		}
		sort.Strings(out)
		return out
	}
	for _, u := range usuarios(listouSegredos) {
		e := listouSegredos[u]
		as = append(as, novo("lnx.k8s.segredos_lidos", Media, "credenciais", "T1552.007", "Segredos do cluster listados pelo usuário "+u,
			"O log de auditoria registra a listagem de segredos (senhas, tokens e chaves guardados no cluster) por um usuário que não é componente do próprio Kubernetes. Listar devolve o conteúdo de todos de uma vez.",
			"Confirme se o usuário e a origem são conhecidos. Se não forem, trate os segredos do espaço listado como expostos e troque-os.").
			com(arqs[0], fmt.Sprintf("%s list secrets espaço %q; %s", e.Horario.UTC().Format(time.RFC3339), e.ObjectRef.Namespace, e.origem())).em(e.Horario.UTC()).chave("k8s.segredos|"+u))
	}
	var us []string
	for u, m := range segredos {
		if _, listou := listouSegredos[u]; !listou && len(m) >= minSegredosLidos {
			us = append(us, u)
		}
	}
	sort.Strings(us)
	for _, u := range us {
		as = append(as, novo("lnx.k8s.segredos_lidos", Media, "credenciais", "T1552.007", fmt.Sprintf("%d segredos do cluster lidos pelo usuário %s", len(segredos[u]), u),
			"O log de auditoria registra a leitura de muitos segredos diferentes por um usuário que não é componente do próprio Kubernetes.",
			"Confirme se o usuário é conhecido. Se não for, trate esses segredos como expostos.").
			com(arqs[0], fmt.Sprintf("%d segredos distintos lidos por %s", len(segredos[u]), u)).chave("k8s.segredos|"+u))
	}
	var rs []string
	for r := range anonimo {
		rs = append(rs, r)
	}
	sort.Strings(rs)
	for _, r := range rs {
		e := anonimo[r]
		as = append(as, novo("lnx.k8s.acesso_anonimo", Alta, "acesso_inicial", "T1190", fmt.Sprintf("Servidor da API atendeu pedido sem autenticação: %s (%d vez(es))", r, nAnonimo[r]),
			"O log de auditoria registra pedidos de usuário anônimo que o servidor da API aceitou, sobre um recurso do cluster. Num cluster bem configurado o usuário anônimo só alcança as páginas de saúde e de versão.",
			"Procure o vínculo de permissão que cita system:anonymous ou system:unauthenticated e remova-o. Levante o que foi lido ou alterado por esses pedidos.").
			com(arqs[0], fmt.Sprintf("%s %s %s; %s", e.Horario.UTC().Format(time.RFC3339), e.Verb, e.RequestURI, e.origem())).em(e.Horario.UTC()).chave("k8s.anonimo|"+r))
	}
	us = nil
	for u, n := range negados {
		if n >= minNegadosEmSerie {
			us = append(us, u)
		}
	}
	sort.Strings(us)
	for _, u := range us {
		e := primeiroNegado[u]
		as = append(as, novo("lnx.k8s.negado_em_serie", Media, "descoberta", "T1613", fmt.Sprintf("Muitos pedidos negados ao usuário %s no servidor da API (%d)", u, negados[u]),
			"O log de auditoria registra uma série de pedidos recusados por falta de permissão para o mesmo usuário. É o rastro de quem testa o que uma credencial consegue fazer no cluster.",
			"Confirme de quem é a credencial e de onde vieram os pedidos.").
			com(arqs[0], fmt.Sprintf("primeiro: %s %s %s; %s", e.Horario.UTC().Format(time.RFC3339), e.Verb, e.RequestURI, e.origem())).em(e.Horario.UTC()).chave("k8s.negado|"+u))
	}
	return res, as, linha, avisos
}

// comandoDoExec tira da URL do pedido o comando executado ("command=sh&command=-c").
func comandoDoExec(uri string) string {
	_, q, ok := strings.Cut(uri, "?")
	if !ok {
		return ""
	}
	var partes []string
	for _, p := range strings.Split(q, "&") {
		if v, ok := strings.CutPrefix(p, "command="); ok {
			v = strings.NewReplacer("+", " ", "%20", " ", "%2F", "/", "%3D", "=", "%7C", "|", "%3B", ";", "%26", "&", "%22", `"`, "%27", "'").Replace(v)
			partes = append(partes, v)
		}
	}
	if len(partes) == 0 {
		return ""
	}
	return "comando: " + resumir(strings.Join(partes, " "), 160)
}
