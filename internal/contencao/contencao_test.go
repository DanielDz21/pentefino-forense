package contencao

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/assinatura"
	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

// falso é uma máquina de mentira: guarda o que foi pedido e simula o estado
// do nftables, do firewall do Windows, das contas e dos processos.
type falso struct {
	chamadas  []string
	entradas  []string
	ambiente  map[string]string
	shadow    string
	isolada   bool
	regrasWin int
	perfis    string
	contasWin map[string]string
	procs     map[int][2]string // pid -> início, nome
	parados   map[int]bool
	meus      map[int]bool
	falhar    string // comando que deve falhar
}

func (f *falso) rodar(entrada, nome string, args ...string) (string, error) {
	linha := nome + " " + strings.Join(args, " ")
	f.chamadas = append(f.chamadas, linha)
	f.entradas = append(f.entradas, entrada)
	if f.falhar != "" && strings.Contains(linha, f.falhar) {
		return "falha simulada", errors.New("falha simulada")
	}
	switch {
	case linha == "nft --version":
		return "nftables v1.0", nil
	case strings.HasPrefix(linha, "nft list table"):
		if !f.isolada {
			return "", errors.New("No such file or directory")
		}
	case linha == "nft -f -":
		f.isolada = true
	case strings.HasPrefix(linha, "nft delete table"):
		f.isolada = false
	case strings.HasPrefix(linha, "usermod -L"):
		f.shadow = strings.Replace(f.shadow, "suporte:$6$x", "suporte:!$6$x", 1)
	case nome == "powershell.exe":
		script := args[len(args)-1]
		switch {
		case strings.Contains(script, ".Count"):
			return fmt.Sprint(f.regrasWin), nil
		case strings.Contains(script, "Get-NetFirewallProfile"):
			return f.perfis, nil
		case strings.Contains(script, "New-NetFirewallRule"):
			f.regrasWin = 2
		case strings.Contains(script, "Remove-NetFirewallRule"):
			f.regrasWin = 0
		case strings.Contains(script, "Get-LocalUser"):
			for nome, estado := range f.contasWin {
				if strings.Contains(script, "'"+nome+"'") {
					return estado + "\r\n", nil
				}
			}
			return "", errors.New("não encontrada")
		case strings.Contains(script, "Disable-LocalUser"):
			f.contasWin["suporte"] = "False"
		case strings.Contains(script, "Enable-LocalUser"):
			f.contasWin["suporte"] = "True"
		}
	}
	return "", nil
}
func (f *falso) ler(string) ([]byte, error) { return []byte(f.shadow), nil }
func (f *falso) env(n string) string        { return f.ambiente[n] }
func (f *falso) processo(pid int) (string, string, error) {
	p, ok := f.procs[pid]
	if !ok {
		return "", "", errors.New("não existe")
	}
	return p[0], p[1], nil
}
func (f *falso) ancestrais() map[int]bool { return f.meus }
func (f *falso) suspender(pid int) error  { f.parados[pid] = true; return nil }
func (f *falso) retomar(pid int) error    { delete(f.parados, pid); return nil }

func novoFalso() *falso {
	return &falso{ambiente: map[string]string{"USER": "root", "SUDO_USER": "ana", "SSH_CONNECTION": "10.0.0.7 51000 10.0.0.20 22"},
		shadow:    "root:$6$r:19000:0:99999:7:::\nsuporte:$6$x:19000:0:99999:7::20454:\nana:$6$a:19000:0:99999:7:::\n",
		perfis:    "Domain=True;Private=False;Public=True",
		contasWin: map[string]string{"suporte": "True", "antiga": "False"},
		procs:     map[int][2]string{4321: {"900", "minerador"}, 100: {"5", "sshd"}}, parados: map[int]bool{}, meus: map[int]bool{100: true, 4000: true}}
}

func sessao(t *testing.T, so string, f *falso) *Sessao {
	t.Helper()
	relogio := time.Date(2027, 1, 12, 10, 0, 0, 0, time.UTC)
	return &Sessao{Pacote: "srv01_INC_20270112T090000Z.zip", PacoteSHA: "abc", Maquina: "srv01", Sistema: so, Operador: "Ana Souza",
		Arquivo: filepath.Join(t.TempDir(), "srv01_INC_20270112T090000Z_contencao.jsonl"), sis: f,
		agora: func() time.Time { relogio = relogio.Add(time.Second); return relogio }}
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestContencaoNoLinux(t *testing.T) {
	f := novoFalso()
	s := sessao(t, "linux", f)
	_, priv, _ := gerarChave(t)
	s.Chave = priv

	ms, avisos, err := s.Planejar(Pedido{Isolar: true, Manter: []netip.Addr{ip("10.0.0.50")}, Contas: []string{"suporte"}, Processos: []int{4321}})
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 3 || len(avisos) != 1 || !strings.Contains(avisos[0], "10.0.0.7") {
		t.Fatalf("plano: %d medidas, avisos %v", len(ms), avisos)
	}
	if f.isolada || len(f.parados) != 0 {
		t.Fatal("planejar não pode alterar a máquina")
	}
	feitos, err := s.Aplicar(ms)
	if err != nil || len(feitos) != 3 {
		t.Fatal(err, feitos)
	}
	regras := ""
	for i, c := range f.chamadas {
		if c == "nft -f -" {
			regras = f.entradas[i]
		}
	}
	for _, quer := range []string{"table inet pentefino_contencao", "hook input priority -300; policy drop;", "hook output", "hook forward", `iif "lo" accept`, "ip saddr { 10.0.0.7, 10.0.0.50 } accept", "ip daddr { 10.0.0.7, 10.0.0.50 } accept"} {
		if !strings.Contains(regras, quer) {
			t.Errorf("regras do nftables sem %q:\n%s", quer, regras)
		}
	}
	if !f.isolada || !f.parados[4321] || !strings.Contains(f.shadow, "suporte:!") {
		t.Errorf("medidas não aplicadas: isolada=%v parados=%v", f.isolada, f.parados)
	}
	rs, err := Ler(s.Arquivo)
	if err != nil || len(rs) != 3 || len(Ativas(rs)) != 3 {
		t.Fatal(err, rs)
	}
	if rs[1].Antes["expira"] != "20454" || rs[1].Antes["travada"] != "nao" || rs[0].Operador != "Ana Souza" || rs[2].Anterior == "" || rs[0].Anterior != "" {
		t.Errorf("registro incompleto: %+v", rs[1])
	}
	if v, err := assinatura.Verificar(s.Arquivo, nil); err != nil || !v.HashConfere || !v.AssinaturaOK {
		t.Errorf("assinatura do registro: %v %+v", err, v)
	}
	// Segunda vez: a rede já está isolada.
	if _, _, err := s.Planejar(Pedido{Isolar: true, Manter: []netip.Addr{ip("10.0.0.50")}}); err == nil || !strings.Contains(err.Error(), "já está isolada") {
		t.Errorf("isolar duas vezes: %v", err)
	}

	// Desfaz só o processo, depois o resto, na ordem inversa.
	if d, err := s.Desfazer(3); err != nil || len(d) != 1 || f.parados[4321] {
		t.Fatal(err, d)
	}
	antes := len(f.chamadas)
	d, err := s.Desfazer(0)
	if err != nil || len(d) != 2 || d[0].Desfaz != 2 || d[1].Desfaz != 1 {
		t.Fatal(err, d)
	}
	desfeito := strings.Join(f.chamadas[antes:], " | ")
	if !strings.Contains(desfeito, "usermod -e 2026-01-01 suporte | usermod -U suporte") || !strings.Contains(desfeito, "nft delete table inet pentefino_contencao") || f.isolada {
		t.Errorf("desfazer rodou: %s", desfeito)
	}
	rs, _ = Ler(s.Arquivo)
	if len(rs) != 6 || len(Ativas(rs)) != 0 {
		t.Errorf("depois de desfazer: %d linhas, %d ativas", len(rs), len(Ativas(rs)))
	}
	if _, err := s.Desfazer(0); err == nil {
		t.Error("desfazer sem medida ativa deveria falhar")
	}
	if v, err := assinatura.Verificar(s.Arquivo, nil); err != nil || !v.HashConfere || !v.AssinaturaOK {
		t.Errorf("assinatura depois de desfazer: %v", err)
	}

	// Linha alterada ou apagada quebra o encadeamento.
	dados, _ := os.ReadFile(s.Arquivo)
	os.WriteFile(s.Arquivo, []byte(strings.Replace(string(dados), "Ana Souza", "Outra Pessoa", 1)), 0o600)
	if _, err := Ler(s.Arquivo); err == nil || !strings.Contains(err.Error(), "encadeamento") {
		t.Errorf("linha alterada: %v", err)
	}
	linhas := strings.SplitAfter(string(dados), "\n")
	os.WriteFile(s.Arquivo, []byte(strings.Join(append(linhas[:1], linhas[2:]...), "")), 0o600)
	if _, err := Ler(s.Arquivo); err == nil {
		t.Error("linha apagada deveria quebrar o encadeamento")
	}
}

func gerarChave(t *testing.T) (string, []byte, error) {
	t.Helper()
	dir := t.TempDir()
	privArq, _, err := assinatura.GerarChaves(dir)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := assinatura.LerPrivada(privArq)
	if err != nil {
		t.Fatal(err)
	}
	return privArq, priv, nil
}

func TestNaoCortaOProprioAcesso(t *testing.T) {
	casos := []struct {
		nome   string
		pedido Pedido
		ajuste func(*falso)
		contem string
	}{
		{"isolar sem endereço e sem SSH", Pedido{Isolar: true}, func(f *falso) { delete(f.ambiente, "SSH_CONNECTION") }, "informe -manter"},
		{"sem-acesso com manter", Pedido{Isolar: true, SemAcesso: true, Manter: []netip.Addr{ip("10.0.0.1")}}, nil, "não combina"},
		{"a própria conta", Pedido{Contas: []string{"Ana"}}, nil, "cortaria o seu acesso"},
		{"root", Pedido{Contas: []string{"root"}}, nil, "cortaria o seu acesso"},
		{"conta inexistente", Pedido{Contas: []string{"fantasma"}}, nil, "não existe"},
		{"nome com aspas", Pedido{Contas: []string{"a'; rm -rf /"}}, nil, "inválido"},
		{"processo do sistema", Pedido{Processos: []int{1}}, nil, "do sistema"},
		{"a própria sessão", Pedido{Processos: []int{100}}, nil, "cortaria o seu acesso"},
		{"processo inexistente", Pedido{Processos: []int{9999}}, nil, "não existe"},
	}
	for _, c := range casos {
		f := novoFalso()
		if c.ajuste != nil {
			c.ajuste(f)
		}
		s := sessao(t, "linux", f)
		_, _, err := s.Planejar(c.pedido)
		if err == nil || !strings.Contains(err.Error(), c.contem) {
			t.Errorf("%s: erro %v, queria conter %q", c.nome, err, c.contem)
		}
		if rs, _ := Ler(s.Arquivo); len(rs) != 0 || f.isolada {
			t.Errorf("%s: pedido recusado deixou registro ou alterou a máquina", c.nome)
		}
	}
	// -sem-acesso é aceito de propósito, e não mantém nem a sessão SSH.
	f := novoFalso()
	s := sessao(t, "linux", f)
	ms, avisos, err := s.Planejar(Pedido{Isolar: true, SemAcesso: true})
	if err != nil || len(avisos) != 0 || !strings.Contains(ms[0].alvo, "nenhum endereço") {
		t.Errorf("sem-acesso: %v %v", err, avisos)
	}
	// Processo que morreu e teve o número reaproveitado não é retomado.
	ms, _, _ = s.Planejar(Pedido{Processos: []int{4321}})
	if _, err := s.Aplicar(ms); err != nil {
		t.Fatal(err)
	}
	f.procs[4321] = [2]string{"7777", "outro"}
	d, err := s.Desfazer(0)
	if err != nil || !strings.Contains(d[0].Comandos[0], "outro processo") || !f.parados[4321] {
		t.Errorf("número reaproveitado: %v %+v", err, d)
	}
	// Falha ao aplicar fica registrada e não conta como ativa.
	f = novoFalso()
	f.falhar = "nft -f"
	s = sessao(t, "linux", f)
	ms, _, _ = s.Planejar(Pedido{Isolar: true, Manter: []netip.Addr{ip("10.0.0.50")}, Processos: []int{4321}})
	feitos, err := s.Aplicar(ms)
	rs, _ := Ler(s.Arquivo)
	if err == nil || len(feitos) != 1 || len(rs) != 1 || rs[0].OK() || len(Ativas(rs)) != 0 || len(f.parados) != 0 {
		t.Errorf("falha ao aplicar: %v %+v", err, rs)
	}
}

func TestContencaoNoWindows(t *testing.T) {
	f := novoFalso()
	f.ambiente = map[string]string{"USERNAME": "lab"}
	s := sessao(t, "windows", f)
	ms, _, err := s.Planejar(Pedido{Isolar: true, Manter: []netip.Addr{ip("192.168.1.10"), ip("10.0.0.5")}, Contas: []string{"suporte", "antiga"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Aplicar(ms); err != nil {
		t.Fatal(err)
	}
	todos := strings.Join(f.chamadas, "\n")
	for _, quer := range []string{"Set-NetFirewallProfile -All -Enabled True", "-Direction Inbound -Action Block", "-Direction Outbound -Action Block",
		"'0.0.0.0-10.0.0.4','10.0.0.6-192.168.1.9','192.168.1.11-255.255.255.255','::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'", "Disable-LocalUser -Name 'suporte'"} {
		if !strings.Contains(todos, quer) {
			t.Errorf("comandos sem %q:\n%s", quer, todos)
		}
	}
	antes := len(f.chamadas)
	if _, err := s.Desfazer(0); err != nil {
		t.Fatal(err)
	}
	desfeito := strings.Join(f.chamadas[antes:], "\n")
	// O perfil que estava desligado volta a ficar desligado; a conta que já estava desativada continua.
	if !strings.Contains(desfeito, "Remove-NetFirewallRule -Group 'Pentefino contencao'; Set-NetFirewallProfile -Name Private -Enabled False") ||
		strings.Contains(desfeito, "-Name Domain") || !strings.Contains(desfeito, "Enable-LocalUser -Name 'suporte'") || strings.Contains(desfeito, "'antiga'") {
		t.Errorf("desfazer no Windows:\n%s", desfeito)
	}
	if f.regrasWin != 0 || f.contasWin["suporte"] != "True" || f.contasWin["antiga"] != "False" {
		t.Errorf("estado final: %+v regras=%d", f.contasWin, f.regrasWin)
	}
}

func TestFaixasFora(t *testing.T) {
	casos := []struct {
		manter []string
		v6     bool
		quer   string
	}{
		{nil, false, "0.0.0.0-255.255.255.255"},
		{[]string{"0.0.0.0", "255.255.255.255"}, false, "0.0.0.1-255.255.255.254"},
		{[]string{"10.0.0.1", "10.0.0.2"}, false, "0.0.0.0-10.0.0.0 10.0.0.3-255.255.255.255"},
		{[]string{"10.0.0.1", "fd00::5"}, true, "::-fd00::4 fd00::6-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
	}
	for _, c := range casos {
		var as []netip.Addr
		for _, m := range c.manter {
			as = append(as, ip(m))
		}
		if tem := strings.Join(faixasFora(as, c.v6), " "); tem != c.quer {
			t.Errorf("faixasFora(%v, %v) = %q, queria %q", c.manter, c.v6, tem, c.quer)
		}
	}
}

func TestAbrir(t *testing.T) {
	host, _ := os.Hostname()
	pacote := func(maquina, disco string, estragar bool) string {
		pasta := filepath.Join(t.TempDir(), maquina+"_CASO_20270112T090000Z")
		os.MkdirAll(filepath.Join(pasta, "sistema"), 0o755)
		arq := filepath.Join(pasta, "sistema", "host.json")
		os.WriteFile(arq, []byte(`{"hostname":"x"}`), 0o644)
		soma, n, _ := evidence.HashFile(arq)
		m := &evidence.Manifest{OS: "linux", Hostname: maquina, DiscoMontado: disco, Started: time.Now().UTC(), Finished: time.Now().UTC()}
		m.Add(evidence.Entry{ArtifactID: "host", File: "sistema/host.json", SHA256: soma, Size: n, Status: evidence.StatusOK})
		if err := m.Write(pasta); err != nil {
			t.Fatal(err)
		}
		if estragar {
			os.WriteFile(arq, []byte(`{"hostname":"y"}`), 0o644)
		}
		z, _, err := evidence.Zip(pasta)
		if err != nil {
			t.Fatal(err)
		}
		return z
	}
	s, err := Abrir(pacote(strings.ToUpper(host), "", false), "linux")
	if err != nil || len(s.PacoteSHA) != 64 || !strings.HasSuffix(s.Arquivo, "_CASO_20270112T090000Z_contencao.jsonl") {
		t.Fatalf("pacote bom: %v %+v", err, s)
	}
	for nome, c := range map[string]struct{ z, contem string }{
		"outra máquina": {pacote("outra-maquina", "", false), "só roda na máquina que foi coletada"},
		"disco montado": {pacote(host, "/mnt/disco", false), "disco montado"},
		"adulterado":    {pacote(host, "", true), "não está íntegro"},
		"inexistente":   {filepath.Join(t.TempDir(), "nada.zip"), "não consegui abrir"},
	} {
		if _, err := Abrir(c.z, "linux"); err == nil || !strings.Contains(err.Error(), c.contem) {
			t.Errorf("%s: %v", nome, err)
		}
	}
}
