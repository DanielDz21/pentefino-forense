package analysis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func dadoK8s(t testing.TB, nome string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "k8s", nome))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Saída real do crictl: os três contêineres saem com pod, espaço, privilégio e
// montagens; os volumes que o kubelet monta não contam como pasta da máquina.
func TestConteineresCRI(t *testing.T) {
	cs, err := conteineresCRI([]byte(dadoK8s(t, "crictl_inspect.json")))
	if err != nil || len(cs) != 3 {
		t.Fatalf("esperava 3 contêineres: %d, %v", len(cs), err)
	}
	por := map[string]Conteiner{}
	for _, k := range cs {
		por[k.Nome] = k
		if len(k.idCompleto) != 64 || k.Origem != "cri" || k.Criado.IsZero() || k.Estado != "running" {
			t.Errorf("campos básicos de %s: %+v", k.Nome, k)
		}
	}
	f := por["ferramenta"]
	if !f.Privilegiado || f.PID != "host" || f.Pod != "pentefino-lab-priv" || f.EspacoK8s != "loja" || f.Imagem != "alpine:3.22" || f.Comando != "sleep 86400" {
		t.Errorf("ferramenta: %+v", f)
	}
	if !strings.Contains(strings.Join(f.Montagens, "\n"), "/ -> /maquina") {
		t.Errorf("montagens da ferramenta: %v", f.Montagens)
	}
	if s := por["site"]; s.Privilegiado || s.PID == "host" || s.Rede == "host" || len(s.Montagens) != 0 {
		t.Errorf("site devia sair sem privilégio e sem pasta da máquina: %+v", s)
	}
	if p := por["kube-proxy"]; !p.Privilegiado || p.Rede != "host" || p.EspacoK8s != "kube-system" {
		t.Errorf("kube-proxy: %+v", p)
	}
}

func coletaDeNoK8s(t *testing.T, atacado bool) string {
	arqs := map[string]string{
		"arquivos/etc/kubernetes/manifests/etcd.yaml": dadoK8s(t, "etcd.yaml"),
		"arquivos/var/lib/kubelet/config.yaml":        dadoK8s(t, "kubelet_padrao.yaml"),
	}
	if atacado {
		arqs["cri/inspecao.json"] = dadoK8s(t, "crictl_inspect.json")
		arqs["arquivos/var/log/kubernetes/audit/audit.log"] = dadoK8s(t, "audit.log")
		arqs["arquivos/etc/kubernetes/manifests/pentefino-lab-estatico.yaml"] = dadoK8s(t, "pentefino-lab-estatico.yaml")
		arqs["arquivos/var/lib/kubelet/config.yaml"] = dadoK8s(t, "kubelet_aberto.yaml")
	}
	return coletaFalsa(t, "lnx", arqs)
}

func TestNoKubernetesAtacado(t *testing.T) {
	r, err := Analisar(coletaDeNoK8s(t, true), Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	as := achadosComPrefixo(r, "lnx.k8s.")
	esperado := map[string]Severidade{
		"lnx.k8s.pod_perigoso_criado Pod com acesso à máquina hospedeira criado no cluster: loja/pentefino-lab-priv":                              Alta,
		"lnx.k8s.pod_estatico Pod estático fora dos componentes do Kubernetes: pentefino-lab-estatico":                                            Alta,
		"lnx.k8s.admin_concedido Papel de administrador do cluster concedido: pentefino-lab-admin":                                                Alta,
		"lnx.k8s.kubelet_aberto Kubelet aceita comandos sem autenticação":                                                                         Alta,
		"lnx.k8s.segredos_lidos Segredos do cluster listados pelo usuário system:serviceaccount:loja:pentefino-lab":                               Media,
		"lnx.k8s.exec_em_pod Comando executado dentro de pod pelo servidor da API: loja/site (2 vez(es), usuário kubernetes-admin)":               Media,
		"lnx.k8s.exec_em_pod Comando executado dentro de pod pelo servidor da API: loja/pentefino-lab-priv (1 vez(es), usuário kubernetes-admin)": Media,
	}
	for k, sev := range esperado {
		if a, ok := as[k]; !ok || a.Severidade != sev {
			t.Errorf("faltou ou veio com outra gravidade: %s\nachados: %v", k, chavesDe(as))
		}
	}
	if len(as) != len(esperado) {
		t.Errorf("achados a mais (os componentes do cluster não podem disparar): %v", chavesDe(as))
	}
	exec := as["lnx.k8s.exec_em_pod Comando executado dentro de pod pelo servidor da API: loja/site (2 vez(es), usuário kubernetes-admin)"]
	if len(exec.Evidencias) != 2 || !strings.Contains(exec.Evidencias[0].Trecho, "comando: sh -c mkdir -p /tmp/.cache") {
		t.Errorf("o comando executado devia estar na evidência: %+v", exec.Evidencias)
	}
	if k := r.Linux.K8s; k == nil || k.PodsEstaticos != 2 || k.ExecucoesEmPod != 3 || k.ConteineresDoNo != 3 || !k.AuditoriaPresente {
		t.Errorf("resumo: %+v", k)
	}
	cont := achadosComPrefixo(r, "lnx.conteiner.")
	if a := cont["lnx.conteiner.raiz_montada Contêiner com a raiz da máquina montada: loja/pentefino-lab-priv/ferramenta"]; a.Severidade != Alta {
		t.Errorf("raiz montada: %v", chavesDe(cont))
	}
	if a := cont["lnx.conteiner.privilegiado Contêiner em modo privilegiado: kube-system/kube-proxy-s6p6g/kube-proxy"]; a.Severidade != Baixa {
		t.Errorf("o kube-proxy é do sistema e fica em baixa: %v", chavesDe(cont))
	}
}

func TestNoKubernetesLimpo(t *testing.T) {
	r, err := Analisar(coletaDeNoK8s(t, false), Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	if as := achadosComPrefixo(r, "lnx."); len(as) != 0 {
		t.Errorf("nó como o kubeadm instala não pode ter achado: %v", chavesDe(as))
	}
	if k := r.Linux.K8s; k == nil || k.PodsEstaticos != 1 || k.AuditoriaPresente {
		t.Errorf("resumo: %+v", k)
	}
}

func TestKubeletFrouxo(t *testing.T) {
	for cfg, sev := range map[string]Severidade{
		"authentication:\n  anonymous:\n    enabled: true\nauthorization:\n  mode: Webhook\n": Media,
		"authorization:\n  mode: AlwaysAllow\n":                                               Media,
		"readOnlyPort: 10255\nauthorization:\n  mode: Webhook\n":                              Baixa,
	} {
		r, err := Analisar(coletaFalsa(t, "lnx", map[string]string{"arquivos/var/lib/kubelet/config.yaml": cfg}), Opcoes{SemSigma: true}, "teste")
		if err != nil {
			t.Fatal(err)
		}
		as := achadosComPrefixo(r, "lnx.k8s.kubelet_aberto")
		if len(as) != 1 {
			t.Fatalf("%q: %v", cfg, chavesDe(as))
		}
		for _, a := range as {
			if a.Severidade != sev {
				t.Errorf("%q: %v", cfg, chavesDe(as))
			}
		}
	}
}

func TestComandoDoExec(t *testing.T) {
	if g := comandoDoExec("/api/v1/namespaces/loja/pods/site/exec?command=sh&command=-c&command=id%3B+cat+%2Fetc%2Fhostname&container=site&stdout=true"); g != "comando: sh -c id; cat /etc/hostname" {
		t.Error(g)
	}
	if g := comandoDoExec("/api/v1/namespaces/loja/pods/site/attach"); g != "" {
		t.Error(g)
	}
}

func FuzzK8s(f *testing.F) {
	f.Add(dadoK8s(f, "pentefino-lab-estatico.yaml"), dadoK8s(f, "kubelet_aberto.yaml"), `{"stage":"ResponseComplete","verb":"create","user":{"username":"x"},"objectRef":{"resource":"pods","namespace":"a","name":"b"},"responseStatus":{"code":201},"requestObject":{"spec":{"hostPID":true}}}`, `{"status":{"id":"abc","mounts":[{"hostPath":"/"}]}}`)
	f.Add("kind: Pod\nspec: [", "authorization: 3", "{", "{")
	f.Add("a: &a [*a, *a]\nkind: Pod", "", `{"stage":"ResponseComplete","objectRef":{"resource":"clusterrolebindings"},"verb":"create","responseStatus":{"code":201},"requestObject":[]}`, "[]")
	f.Fuzz(func(t *testing.T, manifesto, kubelet, auditoria, cri string) {
		c := coletaFalsa(t, "lnx", map[string]string{
			"arquivos/etc/kubernetes/manifests/m.yaml":    manifesto,
			"arquivos/var/lib/kubelet/config.yaml":        kubelet,
			"arquivos/var/log/kubernetes/audit/audit.log": auditoria,
			"cri/inspecao.json":                           cri,
		})
		if _, err := Analisar(c, Opcoes{SemSigma: true}, "teste"); err != nil {
			t.Skip()
		}
	})
}
