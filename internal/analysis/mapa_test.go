package analysis

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const cabEventos = "HorarioUTC,Log,Id,Nivel,Provedor,Dados,Mensagem\n"

func hostJSON(ips ...string) string {
	var e []string
	for _, ip := range ips {
		e = append(e, `"`+ip+`/24"`)
	}
	return `{"interfaces":[{"nome":"lo","enderecos":["127.0.0.1/8"]},{"nome":"eth0","enderecos":[` + strings.Join(e, ",") + `]}]}`
}

// evento4624 monta a linha do CSV de eventos-chave de um logon (propriedades
// na ordem do evento 4624).
func evento4624(quando, conta, dominio, tipo, estacao, ip string) string {
	p := []string{"S-1-0-0", "-", "-", "0x0", "S-1-5-21-1-2-3-1105", conta, dominio, "0x1a2b3c", tipo, "NtLmSsp", "NTLM", estacao, "{00000000-0000-0000-0000-000000000000}", "-", "NTLM V2", "128", "0x0", "-", ip, "49152"}
	return quando + ",Security,4624,Informações,Microsoft-Windows-Security-Auditing," + strings.Join(p, " | ") + ",Logon\n"
}

func evento4625(quando, conta, ip string) string {
	p := []string{"S-1-0-0", "-", "-", "0x0", "S-1-0-0", conta, "EMPRESA", "0xc000006d", "%%2313", "0xc000006a", "3", "NtLmSsp", "NTLM", "ATACANTE", "-", "-", "0", "0x0", "-", ip, "49153"}
	return quando + ",Security,4625,Informações,Microsoft-Windows-Security-Auditing," + strings.Join(p, " | ") + ",Falha\n"
}

func evento4648(quando, quem, conta, destino string) string {
	p := []string{"S-1-5-21-1-2-3-1105", quem, "EMPRESA", "0x1a2b3c", "{00000000-0000-0000-0000-000000000000}", conta, "EMPRESA", "{00000000-0000-0000-0000-000000000000}", destino, destino, "0x4", "C:\\Windows\\System32\\mstsc.exe", "-", "-"}
	return quando + ",Security,4648,Informações,Microsoft-Windows-Security-Auditing," + strings.Join(p, " | ") + ",Credenciais explícitas\n"
}

func TestAcessosWindows(t *testing.T) {
	col := coletaFalsaHost(t, "windows", "SRV-ARQ01", "acessos", map[string]string{
		"logs/eventos_chave.csv": cabEventos +
			evento4624("2027-01-10T03:10:00.0000000Z", "admin.ti", "EMPRESA", "10", "PC-ANA", "10.0.0.21") +
			evento4624("2027-01-10T03:10:02.0000000Z", "admin.ti", "EMPRESA", "3", "PC-ANA", "10.0.0.21") + // repetido em 5 s
			evento4624("2027-01-10T03:20:00.0000000Z", "SRV-ARQ01$", "EMPRESA", "3", "-", "10.0.0.5") + // conta de máquina
			evento4624("2027-01-10T03:21:00.0000000Z", "ana", "SRV-ARQ01", "2", "SRV-ARQ01", "127.0.0.1") + // logon local
			evento4624("2027-01-10T03:22:00.0000000Z", "svc", "EMPRESA", "3", "-", "::ffff:10.0.0.30") +
			evento4625("2027-01-10T03:00:00.0000000Z", "administrador", "203.0.113.7") +
			evento4648("2027-01-10T03:30:00.0000000Z", "admin.ti", "admin.ti", "srv-bd01.empresa.local") +
			evento4648("2027-01-10T03:31:00.0000000Z", "admin.ti", "admin.ti", "localhost") +
			"2027-01-10T03:40:00.0000000Z,Microsoft-Windows-TerminalServices-LocalSessionManager/Operational,21,Informações,X,EMPRESA\\joao | 2 | 10.0.0.40,Sessão\n" +
			"2027-01-10T03:41:00.0000000Z,Microsoft-Windows-TerminalServices-LocalSessionManager/Operational,21,Informações,X,EMPRESA\\joao | 1 | LOCAL,Sessão\n",
	})
	r, err := Analisar(col, Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	var linhas []string
	for _, a := range r.Acessos {
		linhas = append(linhas, fmt.Sprintf("%s %s %s %s %s %v", a.Horario.Format("15:04"), a.Sentido, a.Outro, a.Conta, a.Protocolo, a.Sucesso))
	}
	quer := []string{
		"03:00 entrada 203.0.113.7 EMPRESA\\administrador rede false",
		"03:10 entrada 10.0.0.21 EMPRESA\\admin.ti RDP true",
		"03:22 entrada 10.0.0.30 EMPRESA\\svc rede true",
		"03:30 saída srv-bd01.empresa.local EMPRESA\\admin.ti credencial explícita true",
		"03:40 entrada 10.0.0.40 EMPRESA\\joao RDP true",
	}
	if strings.Join(linhas, "\n") != strings.Join(quer, "\n") {
		t.Errorf("acessos:\n%s\nesperado:\n%s", strings.Join(linhas, "\n"), strings.Join(quer, "\n"))
	}
	if r.Acessos[1].Estacao != "PC-ANA" {
		t.Errorf("estação: %+v", r.Acessos[1])
	}
	saida := t.TempDir()
	if _, err := r.Gravar(saida, col); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(saida, "acessos.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if ls, err := csv.NewReader(f).ReadAll(); err != nil || len(ls) != 6 || ls[2][2] != "10.0.0.21" || ls[2][6] != "true" {
		t.Errorf("acessos.csv: %v (erro %v)", ls, err)
	}
}

func TestAcessosLinux(t *testing.T) {
	col := coletaFalsaHost(t, "linux", "srv-web01", "acessos", map[string]string{
		"arquivos/var/log/auth.log": "2027-01-10T03:15:00.123456+00:00 srv-web01 sshd[812]: Accepted publickey for deploy from 10.0.0.21 port 51234 ssh2: ED25519 SHA256:abc\n" +
			"2027-01-10T03:16:00.000000-03:00 srv-web01 sshd[813]: Failed password for invalid user oracle from 203.0.113.7 port 40000 ssh2\n" +
			"2027-01-10T03:17:00.000000+00:00 srv-web01 sshd[814]: Accepted password for root from 127.0.0.1 port 40001 ssh2\n" +
			"Jan 10 03:18:00 srv-web01 sshd[815]: Accepted password for ana from 10.0.0.22 port 40002 ssh2\n" +
			"2027-01-10T03:19:00.000000+00:00 srv-web01 sudo: ana : TTY=pts/0 ; COMMAND=/bin/ls\n",
		// a mesma linha no journal: não pode contar duas vezes
		"logs/journal_7d.txt": "2027-01-10T03:15:00.123456+0000 srv-web01 sshd[812]: Accepted publickey for deploy from 10.0.0.21 port 51234 ssh2: ED25519 SHA256:abc\n",
	})
	r, err := Analisar(col, Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	var linhas []string
	for _, a := range r.Acessos {
		linhas = append(linhas, fmt.Sprintf("%s %s %s %s %v", a.Horario.Format("2006-01-02 15:04"), a.Outro, a.Conta, a.Protocolo, a.Sucesso))
	}
	ano := r.Coleta.Finished.Year() // a linha sem ano recebe o da coleta
	if time.Date(ano, 1, 10, 3, 18, 0, 0, time.UTC).After(r.Coleta.Finished.Add(24 * time.Hour)) {
		ano--
	}
	quer := []string{"2027-01-10 03:15 10.0.0.21 deploy SSH true", "2027-01-10 06:16 203.0.113.7 oracle SSH false", fmt.Sprintf("%d-01-10 03:18 10.0.0.22 ana SSH true", ano)}
	achou := map[string]bool{}
	for _, l := range linhas {
		achou[l] = true
	}
	for _, q := range quer {
		if !achou[q] {
			t.Errorf("faltou %q em:\n%s", q, strings.Join(linhas, "\n"))
		}
	}
	if len(linhas) != 3 {
		t.Errorf("esperava 3 acessos:\n%s", strings.Join(linhas, "\n"))
	}
}

// Incidente montado: um endereço externo erra a senha e entra no servidor
// web; dele a conta deploy vai ao banco e ao servidor de arquivos; uma
// estação interna que não foi coletada também acessa o banco.
func coletasDoIncidente(t *testing.T) []string {
	ssh := func(hora, conta, ip string, ok bool) string {
		if ok {
			return "2027-01-10T" + hora + ".000000+00:00 h sshd[9]: Accepted password for " + conta + " from " + ip + " port 40000 ssh2\n"
		}
		return "2027-01-10T" + hora + ".000000+00:00 h sshd[9]: Failed password for " + conta + " from " + ip + " port 40000 ssh2\n"
	}
	return []string{
		coletaFalsaHost(t, "linux", "srv-web01", "web", map[string]string{"sistema/host.json": hostJSON("10.0.0.11"),
			"arquivos/var/log/auth.log": ssh("02:50:00", "deploy", "203.0.113.7", false) + ssh("02:51:00", "deploy", "203.0.113.7", false) + ssh("03:00:00", "deploy", "203.0.113.7", true) +
				ssh("02:00:00", "root", "198.51.100.1", false) + ssh("02:01:00", "root", "198.51.100.2", false)}),
		coletaFalsaHost(t, "linux", "srv-bd01", "bd", map[string]string{"sistema/host.json": hostJSON("10.0.0.12"),
			"arquivos/var/log/auth.log": ssh("03:10:00", "deploy", "10.0.0.11", true) + ssh("03:05:00", "ana", "10.0.0.99", true)}),
		coletaFalsaHost(t, "windows", "SRV-ARQ01", "arq", map[string]string{"sistema/host.json": hostJSON("10.0.0.13"),
			"logs/eventos_chave.csv": cabEventos + evento4624("2027-01-10T03:20:00.0000000Z", "deploy", "EMPRESA", "3", "SRV-WEB01", "10.0.0.11") +
				evento4648("2027-01-10T03:25:00.0000000Z", "deploy", "deploy", "srv-bd01.empresa.local")}),
		coletaFalsaHost(t, "linux", "srv-quieto", "quieto", map[string]string{"sistema/host.json": hostJSON("10.0.0.14")}),
	}
}

func TestMapaDoIncidente(t *testing.T) {
	saida := t.TempDir()
	c, err := Consolidar(coletasDoIncidente(t), Opcoes{SemSigma: true}, "teste", saida, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := c.Mapa
	if m == nil {
		t.Fatal("mapa não montado")
	}
	var nos, setas []string
	for _, n := range m.Nos {
		nos = append(nos, n.Rotulo)
	}
	for _, e := range m.Arestas {
		setas = append(setas, fmt.Sprintf("%s -> %s [%s] %d/%d", m.Rotulo(e.De), m.Rotulo(e.Para), strings.Join(e.Contas, ","), e.Sucessos, e.Falhas))
	}
	querNos := "2 endereço(s) que só erraram a senha, 203.0.113.7, srv-web01, 10.0.0.99, srv-bd01, SRV-ARQ01"
	if strings.Join(nos, ", ") != querNos {
		t.Errorf("nós (na ordem do primeiro acesso):\n%s\nesperado:\n%s", strings.Join(nos, ", "), querNos)
	}
	querSetas := []string{
		"2 endereço(s) que só erraram a senha -> srv-web01 [root] 0/2",
		"203.0.113.7 -> srv-web01 [deploy] 1/2",
		"10.0.0.99 -> srv-bd01 [ana] 1/0",
		"srv-web01 -> srv-bd01 [deploy] 1/0",
		"srv-web01 -> SRV-ARQ01 [EMPRESA\\deploy] 1/0",
		"SRV-ARQ01 -> srv-bd01 [EMPRESA\\deploy] 1/0",
	}
	if strings.Join(setas, "\n") != strings.Join(querSetas, "\n") {
		t.Errorf("setas:\n%s\nesperado:\n%s", strings.Join(setas, "\n"), strings.Join(querSetas, "\n"))
	}
	if len(m.ParaColetar) != 1 || m.ParaColetar[0] != "10.0.0.99" {
		t.Errorf("máquinas internas a coletar: %v", m.ParaColetar)
	}
	if len(m.Contas) != 1 || m.Contas[0].Conta != "deploy" || strings.Join(m.Contas[0].Maquinas, ",") != "srv-web01,srv-bd01,SRV-ARQ01" ||
		!m.Contas[0].Inicio.Equal(time.Date(2027, 1, 10, 3, 0, 0, 0, time.UTC)) || !m.Contas[0].Fim.Equal(time.Date(2027, 1, 10, 3, 20, 0, 0, time.UTC)) {
		t.Errorf("conta em várias máquinas: %+v", m.Contas)
	}
	var linha []string
	for _, e := range m.Linha {
		if e.Tipo == "acesso" {
			linha = append(linha, e.Horario.Format("15:04")+" "+e.Maquina+": "+e.Descricao)
		}
	}
	querLinha := []string{"03:00 srv-web01: deploy entrou vindo de 203.0.113.7 (SSH)", "03:05 srv-bd01: ana entrou vindo de 10.0.0.99 (SSH)",
		"03:10 srv-bd01: deploy entrou vindo de srv-web01 (SSH)", "03:20 SRV-ARQ01: EMPRESA\\deploy entrou vindo de srv-web01 (rede)"}
	if strings.Join(linha, "\n") != strings.Join(querLinha, "\n") {
		t.Errorf("linha do tempo única:\n%s\nesperado:\n%s", strings.Join(linha, "\n"), strings.Join(querLinha, "\n"))
	}
	var html bytes.Buffer
	if err := c.HTML(&html); err != nil {
		t.Fatal(err)
	}
	for _, trecho := range []string{`id="mapa"`, "<svg", "não coletada: colete esta", "endereço externo", `id="linha-unica"`, "Mesma conta em várias máquinas", "<option>srv-bd01</option>"} {
		if !strings.Contains(html.String(), trecho) {
			t.Errorf("consolidado.html sem %q", trecho)
		}
	}
	if strings.Contains(html.String(), "srv-quieto</text>") {
		t.Error("máquina sem acesso não devia entrar no desenho")
	}
	if dir := os.Getenv("PENTEFINO_GUARDAR_RELATORIO"); dir != "" {
		os.WriteFile(dir+"/consolidado.html", html.Bytes(), 0o644)
	}
}

func TestSemAcessosNaoHaMapa(t *testing.T) {
	c, err := Consolidar([]string{coletaDe(t, "a", map[string]string{"arquivos/etc/passwd": "root:x:0:0::/root:/bin/bash\n"}),
		coletaDe(t, "b", map[string]string{"arquivos/etc/passwd": "root:x:0:0::/root:/bin/bash\n"})}, Opcoes{SemSigma: true}, "teste", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var html bytes.Buffer
	if c.Mapa != nil || c.HTML(&html) != nil || strings.Contains(html.String(), `id="mapa"`) {
		t.Errorf("sem acessos não devia haver mapa: %+v", c.Mapa)
	}
}
