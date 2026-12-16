package analysis

import (
	"strings"
	"testing"
)

const (
	idAtacado = "de4e15b0c2532cf21c9ba77e49f88a49960340622d0d08a4a68fe43478a644ea"
	idLimpo   = "1111111111111111111111111111111111111111111111111111111111111111"
)

func coletaDeConteineres(t *testing.T, extra map[string]string) string {
	t.Helper()
	arqs := map[string]string{
		"docker/inspecao.json": `[
 {"Id":"` + idAtacado + `","Name":"/loja","Created":"2027-01-10T10:00:00Z","Path":"nginx","Args":[],"State":{"Status":"running","StartedAt":"2027-01-10T10:00:01Z"},
  "Config":{"Image":"nginx:1.27"},"HostConfig":{"Privileged":true,"PidMode":"host","NetworkMode":"bridge"},"Mounts":[]},
 {"Id":"` + idLimpo + `","Name":"/banco","Created":"2027-01-10T09:00:00Z","Path":"postgres","Args":[],"State":{"Status":"running","StartedAt":"2027-01-10T09:00:01Z"},
  "Config":{"Image":"postgres:17"},"HostConfig":{"Privileged":false,"NetworkMode":"bridge","CapAdd":["CAP_SYS_PTRACE"]},"Mounts":[{"Type":"bind","Source":"/etc/localtime","Destination":"/etc/localtime"}]}
]`,
		"processos/processos_proc.csv": "pid,ppid,nome,uid,inicio_utc,exe,exe_apagado,sha256_exe,cmdline,cwd\n" +
			"1,0,systemd,0,2027-01-01T00:00:00Z,/usr/lib/systemd/systemd,false,,/sbin/init,/\n" +
			"900,880,nginx,0,2027-01-10T10:00:01Z,/usr/sbin/nginx,false,,nginx: master,/\n" +
			"955,900,sh,0,2027-01-10T11:00:00Z,/usr/bin/dash,false,,sh -c id,/\n" +
			"700,680,postgres,999,2027-01-10T09:00:01Z,/usr/lib/postgresql/17/bin/postgres,false,,postgres,/\n",
		"processos/isolamento.csv": "pid,cgroup,ns_mnt,ns_pid,ns_net,ns_user,ns_uts,ns_ipc,ns_cgroup\n" +
			"1,/init.scope,4026531841,4026531836,4026531840,4026531837,4026531838,4026531839,4026531835\n" +
			"880,/system.slice/containerd.service,4026531841,4026531836,4026531840,4026531837,4026531838,4026531839,4026531835\n" +
			"900,/system.slice/docker-" + idAtacado + ".scope,4026532500,4026531836,4026532503,4026531837,4026532501,4026532502,4026532504\n" +
			// saiu do isolamento: grupo do contêiner, espaço de montagem da máquina
			"955,/system.slice/docker-" + idAtacado + ".scope,4026531841,4026531836,4026531840,4026531837,4026531838,4026531839,4026532504\n" +
			"700,/system.slice/docker-" + idLimpo + ".scope,4026532600,4026532603,4026532604,4026531837,4026532601,4026532602,4026532605\n",
	}
	for k, v := range extra {
		arqs[k] = v
	}
	return coletaFalsa(t, "lnx", arqs)
}

func achadosComPrefixo(r *Resultado, prefixo string) map[string]Achado {
	out := map[string]Achado{}
	for _, a := range r.Achados {
		if strings.HasPrefix(a.Regra, prefixo) {
			out[a.Regra+" "+a.Titulo] = a
		}
	}
	return out
}

func TestFugaDeConteiner(t *testing.T) {
	r, err := Analisar(coletaDeConteineres(t, nil), Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	as := achadosComPrefixo(r, "lnx.conteiner.")
	fuga, ok := as["lnx.conteiner.fuga Processo de contêiner rodando fora do isolamento: loja (1 processo(s))"]
	if !ok || fuga.Severidade != Critica || len(fuga.Evidencias) != 1 || !strings.Contains(fuga.Evidencias[0].Trecho, "PID 955 sh /usr/bin/dash") {
		t.Errorf("fuga: %+v\nachados: %v", fuga, chavesDe(as))
	}
	if a := as["lnx.conteiner.privilegiado Contêiner em modo privilegiado: loja"]; a.Severidade != Media {
		t.Errorf("privilegiado: %v", chavesDe(as))
	}
	if a := as["lnx.conteiner.capacidade_perigosa Contêiner com capacidade do kernel que permite sair do isolamento: banco"]; a.Severidade != Media || !strings.Contains(a.Explicacao, "SYS_PTRACE") {
		t.Errorf("capacidade: %v", chavesDe(as))
	}
	if len(as) != 3 {
		t.Errorf("esperava três achados de contêiner (/etc/localtime não é pasta sensível): %v", chavesDe(as))
	}
}

func chavesDe(m map[string]Achado) []string {
	var out []string
	for k, a := range m {
		out = append(out, k+" ["+a.Severidade.String()+"]")
	}
	return out
}

// Sem fuga: nenhum processo de contêiner no espaço de montagem da máquina. E a
// coleta feita de dentro de um nó que é ele mesmo um contêiner (laboratório)
// não acusa os processos do próprio nó.
func TestSemFugaDeConteiner(t *testing.T) {
	limpo := "pid,cgroup,ns_mnt\n1,/init.scope,10\n900,/docker/" + idAtacado + ",20\n"
	r, _ := Analisar(coletaDeConteineres(t, map[string]string{"processos/isolamento.csv": limpo}), Opcoes{SemSigma: true}, "teste")
	for k := range achadosComPrefixo(r, "lnx.conteiner.fuga") {
		t.Errorf("não devia haver fuga: %s", k)
	}
	no := "pid,cgroup,ns_mnt\n1,/docker/" + idLimpo + ",10\n50,/docker/" + idLimpo + "/system.slice/kubelet.service,10\n" +
		"900,/docker/" + idLimpo + "/kubelet/kubepods/pod1/" + idAtacado + ",20\n"
	r, _ = Analisar(coletaDeConteineres(t, map[string]string{"processos/isolamento.csv": no}), Opcoes{SemSigma: true}, "teste")
	for k := range achadosComPrefixo(r, "lnx.conteiner.fuga") {
		t.Errorf("processo do próprio nó não é fuga: %s", k)
	}
	// e o que saiu do contêiner dentro desse nó continua sendo visto
	no += "955,/docker/" + idLimpo + "/kubelet/kubepods/pod1/" + idAtacado + ",10\n"
	r, _ = Analisar(coletaDeConteineres(t, map[string]string{"processos/isolamento.csv": no}), Opcoes{SemSigma: true}, "teste")
	if len(achadosComPrefixo(r, "lnx.conteiner.fuga")) != 1 {
		t.Error("fuga dentro de um nó em contêiner devia ser vista")
	}
}

func TestBinarioNovoNaCamada(t *testing.T) {
	m := "/var/lib/docker/rootfs/overlayfs/" + idAtacado
	cam := "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/5280/fs"
	linha := func(resto string) string {
		return `{"montagem":"` + m + `","camada":"` + cam + `",` + resto + "}\n"
	}
	camadas := linha(`"entradas":5`) +
		linha(`"caminho":"/tmp/.cache/kworker","tipo":"arquivo","modo":"-rwxr-xr-x","bytes":2048,"modificado_utc":"2027-01-10T11:05:00Z","executavel":true,"elf":true,"sha256":"aa11"`) +
		linha(`"caminho":"/usr/bin/nmap","tipo":"arquivo","modo":"-rwxr-xr-x","bytes":900,"modificado_utc":"2027-01-10T11:06:00Z","executavel":true,"elf":true,"sha256":"bb22"`) +
		linha(`"caminho":"/var/cache/nginx/x.tmp","tipo":"arquivo","modo":"-rw-------","bytes":10,"modificado_utc":"2027-01-10T11:00:00Z"`) +
		linha(`"caminho":"/usr/share/doc/leia.sh","tipo":"arquivo","modo":"-rw-r--r--","bytes":10,"modificado_utc":"2027-01-10T11:00:00Z","script":true,"sha256":"cc33"`) +
		linha(`"caminho":"/etc/apagado","tipo":"apagado","modo":"----------"`) +
		// camada de contêiner que o inspect não listou: o achado sai pela pasta
		`{"montagem":"/run/x/rootfs","camada":"/snap/77/fs","entradas":1}` + "\n" +
		`{"montagem":"/run/x/rootfs","camada":"/snap/77/fs","caminho":"/usr/local/bin/ferramenta","tipo":"arquivo","modo":"-rwxr-xr-x","bytes":5,"modificado_utc":"2027-01-10T11:00:00Z","executavel":true,"elf":true,"sha256":"dd44"}` + "\n"
	r, err := Analisar(coletaDeConteineres(t, map[string]string{"conteineres/camadas.jsonl": camadas}), Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	as := achadosComPrefixo(r, "lnx.conteiner.binario_novo")
	a, ok := as["lnx.conteiner.binario_novo Programa que não veio da imagem no contêiner loja: 2 arquivo(s), em pasta temporária ou oculta"]
	if !ok || a.Severidade != Alta || len(a.Evidencias) != 2 || !strings.Contains(a.Evidencias[0].Trecho, "/tmp/.cache/kworker") || !strings.Contains(a.Evidencias[0].Trecho, "sha256 aa11") {
		t.Fatalf("binário novo: %+v\n%v", a, chavesDe(as))
	}
	if len(a.Arquivos) != 2 || a.Arquivos[0] != cam+"/tmp/.cache/kworker" {
		t.Errorf("os arquivos têm de ir para o pacote de amostras pelo caminho na máquina: %v", a.Arquivos)
	}
	b, ok := as["lnx.conteiner.binario_novo Programa que não veio da imagem no contêiner camada /snap/77/fs: 1 arquivo(s), nas pastas de programas"]
	if !ok || b.Severidade != Media {
		t.Errorf("camada sem contêiner conhecido: %v", chavesDe(as))
	}
	if r.Linux.CamadasGravaveis != 2 || r.Linux.ArquivosNasCamadas != 6 {
		t.Errorf("resumo: %d camadas, %d arquivos", r.Linux.CamadasGravaveis, r.Linux.ArquivosNasCamadas)
	}
	// listagem cortada e linha estragada viram aviso
	r, _ = Analisar(coletaDeConteineres(t, map[string]string{"conteineres/camadas.jsonl": linha(`"entradas":0,"cortada":true`) + "lixo\n"}), Opcoes{SemSigma: true}, "teste")
	if av := strings.Join(r.Avisos, "\n"); !strings.Contains(av, "foi cortada") || !strings.Contains(av, "lida só em parte") {
		t.Errorf("avisos: %v", r.Avisos)
	}
}

func FuzzConteineres(f *testing.F) {
	f.Add("pid,cgroup,ns_mnt\n1,/,1\n2,/docker/"+idAtacado+",1\n", `{"montagem":"/m","camada":"/c","caminho":"/tmp/x","tipo":"arquivo","elf":true,"executavel":true}`, `[{"Id":"`+idAtacado+`","Name":"/a","HostConfig":{"Privileged":true}}]`)
	f.Add("pid\n\"", "{", "[{")
	f.Fuzz(func(t *testing.T, iso, camadas, inspecao string) {
		c := coletaFalsa(t, "lnx", map[string]string{"processos/isolamento.csv": iso, "conteineres/camadas.jsonl": camadas, "docker/inspecao.json": inspecao, "podman/inspecao.json": inspecao})
		if _, err := Analisar(c, Opcoes{SemSigma: true}, "teste"); err != nil {
			t.Skip()
		}
	})
}
