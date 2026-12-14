package sigma

import (
	"errors"
	"strings"
	"testing"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/evtx"
)

func reg(canal string, id int, campos map[string]string) *Registro {
	e := &evtx.Evento{Canal: canal, EventID: id, Dados: campos}
	return DeEvento(e)
}

func compilar(t *testing.T, y string) *Regra {
	t.Helper()
	r, err := Compilar([]byte(y), "teste.yml")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func casa(r *Regra, ev *Registro) bool {
	c := &Conjunto{Regras: []*Regra{r}}
	ok := false
	c.Avaliar(ev, func(*Regra) { ok = true })
	return ok
}

const sysmon = "Microsoft-Windows-Sysmon/Operational"

func TestModificadoresECuringas(t *testing.T) {
	r := compilar(t, `
title: teste
logsource: {product: windows, category: process_creation}
detection:
  sel_img:
    Image|endswith: ['\powershell.exe', '\pwsh.exe']
  sel_cmd:
    CommandLine|contains|all: [' -enc', 'bypass']
  sel_pai:
    ParentImage: 'C:\Windows\\*\cmd.exe' # \\ = barra literal antes do curinga
  filtro:
    User|startswith: 'NT AUTHORITY\'
  condition: sel_img and sel_cmd and sel_pai and not filtro
`)
	base := map[string]string{
		"Image": `C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.EXE`, "CommandLine": `powershell -ExecutionPolicy ByPass -Enc AAAA`,
		"ParentImage": `C:\Windows\System32\cmd.exe`, "User": `EMPRESA\ana`,
	}
	if !casa(r, reg(sysmon, 1, base)) {
		t.Fatal("devia casar (maiúsculas, endswith, contains|all, curinga)")
	}
	casos := map[string][2]string{
		"canal errado":  {"", ""},
		"falta um all":  {"CommandLine", "powershell -enc AAAA"},
		"filtro":        {"User", `NT AUTHORITY\SYSTEM`},
		"curinga ? não": {"ParentImage", `C:\Windows\cmd.exe`},
	}
	for nome, c := range casos {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		canal := sysmon
		if c[0] == "" {
			canal = "Security"
		} else {
			m[c[0]] = c[1]
		}
		if casa(r, reg(canal, 1, m)) {
			t.Errorf("%s: não devia casar", nome)
		}
	}
	// 4688 do Security traduzido para Image/ParentImage
	m := map[string]string{"NewProcessName": base["Image"], "ParentProcessName": base["ParentImage"],
		"CommandLine": base["CommandLine"], "SubjectUserName": "ana", "SubjectDomainName": "EMPRESA"}
	if !casa(r, reg("Security", 4688, m)) {
		t.Error("4688 devia casar via tradução de campos")
	}
}

func TestCondicoes(t *testing.T) {
	r := compilar(t, `
title: t
logsource: {product: windows, service: security}
detection:
  selection_a: {EventID: 4624}
  selection_b: {LogonType: [3, 10]}
  filter_local: {IpAddress: ['127.0.0.1', '::1', '-']}
  filter_nulo: {WorkstationName: null}
  condition: all of selection_* and not 1 of filter_*
`)
	ok := map[string]string{"LogonType": "10", "IpAddress": "203.0.113.5", "WorkstationName": "PC1"}
	if !casa(r, reg("Security", 4624, ok)) {
		t.Fatal("devia casar")
	}
	ok["WorkstationName"] = ""
	if casa(r, reg("Security", 4624, ok)) {
		t.Error("campo vazio conta como null")
	}
	delete(ok, "WorkstationName")
	if casa(r, reg("Security", 4624, ok)) {
		t.Error("campo ausente conta como null")
	}
	if casa(r, reg("Security", 4625, map[string]string{"LogonType": "10", "IpAddress": "1.2.3.4", "WorkstationName": "x"})) {
		t.Error("EventID diferente")
	}
}

func TestPalavrasRegexCIDRWindashBase64(t *testing.T) {
	r := compilar(t, `
title: t
logsource: {product: windows, service: system}
detection:
  keywords: ['mimikatz', 'sekurlsa::*']
  condition: keywords
`)
	if !casa(r, reg("System", 7045, map[string]string{"ImagePath": `C:\x\MimiKatz.exe`})) {
		t.Error("palavra-chave em qualquer campo")
	}
	r = compilar(t, `
title: t
logsource: {category: network_connection, product: windows}
detection:
  sel: {DestinationIp|cidr: ['10.0.0.0/8', 'fd00::/8']}
  re: {Image|re: '(?i)\\rundll32\.exe$'}
  condition: not sel and re
`)
	if !casa(r, reg(sysmon, 3, map[string]string{"DestinationIp": "8.8.8.8", "Image": `C:\W\RunDLL32.exe`})) {
		t.Error("cidr fora + regex")
	}
	if casa(r, reg(sysmon, 3, map[string]string{"DestinationIp": "10.1.2.3", "Image": `C:\W\rundll32.exe`})) {
		t.Error("cidr dentro")
	}
	r = compilar(t, `
title: t
logsource: {category: process_creation, product: windows}
detection:
  sel: {CommandLine|windash|contains: ' -decode '}
  b64: {CommandLine|base64offset|contains: 'http://'}
  condition: sel or b64
`)
	for _, cmd := range []string{"certutil /decode a b", "certutil \u2013decode a b", "powershell -e " + "aHR0cDovL2V4ZW1wbG8="} {
		if !casa(r, reg(sysmon, 1, map[string]string{"CommandLine": cmd})) {
			t.Errorf("devia casar: %q", cmd)
		}
	}
}

func TestRecusas(t *testing.T) {
	casos := []string{
		"title: t\nlogsource: {product: linux}\ndetection: {s: {a: 1}, condition: s}\n",
		"title: t\nlogsource: {product: windows}\ndetection: {s: {a: 1}, condition: 's | count() > 5'}\n",
		"title: t\nlogsource: {product: windows}\ndetection: {s: {a|xyz: 1}, condition: s}\n",
		"title: t\nlogsource: {product: windows}\ndetection: {s: {a|re: '(?<=x)y'}, condition: s}\n",
	}
	for _, y := range casos {
		if _, err := Compilar([]byte(y), "x.yml"); !errors.Is(err, ErrNaoSuportada) {
			t.Errorf("esperava ErrNaoSuportada, obtive %v para\n%s", err, y)
		}
	}
	if _, err := Compilar([]byte("title: t\nlogsource: {}\ndetection: {s: {a: 1}, condition: s and x}\n"), "x.yml"); err == nil ||
		!strings.Contains(err.Error(), "não definida") {
		t.Errorf("seleção inexistente: %v", err)
	}
}

func TestPacoteEmbutido(t *testing.T) {
	c, err := Embutido()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Regras) < 1500 || len(c.Recusadas) != 0 || !strings.HasPrefix(c.Versao, "SigmaHQ ") {
		t.Fatalf("pacote inesperado: %s (versão %q)", c.Resumo(), c.Versao)
	}
	for _, r := range c.Regras {
		if r.Autor == "" && r.ID == "" {
			t.Errorf("%s sem autor nem id (atribuição exigida pela DRL)", r.Arquivo)
		}
	}
	// regra conhecida do SigmaHQ: uso de pcalua.exe para execução
	ev := reg(sysmon, 1, map[string]string{"Image": `C:\Windows\System32\pcalua.exe`, "CommandLine": `pcalua.exe -a C:\t\x.exe`})
	achou := false
	c.Avaliar(ev, func(r *Regra) {
		if strings.Contains(r.Titulo, "Pcalua") {
			achou = true
			if len(r.Tecnicas()) == 0 {
				t.Errorf("sem técnica ATT&CK: %v", r.Tags)
			}
		}
	})
	if !achou {
		t.Error("regra de pcalua não disparou")
	}
}
