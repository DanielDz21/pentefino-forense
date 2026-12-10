package analysis

import (
	"sort"
	"strings"
)

// Mudanca é um item que apareceu ou sumiu em relação à linha de base.
type Mudanca struct {
	Categoria string     `json:"categoria"`
	Tipo      string     `json:"tipo"` // "novo" ou "removido"
	Item      string     `json:"item"`
	Arquivo   string     `json:"arquivo"`
	Peso      Severidade `json:"peso"`
}

// inventario extrai, por categoria, os itens comparáveis entre duas coletas.
type inventario map[string]map[string]string // categoria -> item -> arquivo de origem

func (inv inventario) add(cat, arq, item string) {
	item = strings.TrimSpace(item)
	if item == "" {
		return
	}
	if inv[cat] == nil {
		inv[cat] = map[string]string{}
	}
	inv[cat][item] = arq
}

// ehOColetor diz se o hash é o do próprio triagem que fez a coleta. Na coleta
// remota o binário fica numa pasta temporária enquanto roda; não é achado.
func (c *Coleta) ehOColetor(sha256 string) bool {
	return sha256 != "" && c.Manifest.ToolSHA256 != "" && strings.EqualFold(sha256, c.Manifest.ToolSHA256)
}

// Categorias comparadas e o peso de um item novo em cada uma.
var pesoCategoria = map[string]Severidade{
	"Administradores":                    Alta,
	"Contas locais":                      Media,
	"Contas com shell":                   Media,
	"Grupos privilegiados":               Alta,
	"Chaves Run e Winlogon":              Alta,
	"Serviços":                           Alta,
	"Tarefas agendadas":                  Alta,
	"Assinaturas WMI":                    Alta,
	"Exclusões do Defender":              Alta,
	"Pasta Inicializar":                  Alta,
	"Chaves SSH autorizadas":             Alta,
	"Entradas de cron":                   Alta,
	"Unidades systemd locais":            Alta,
	"Unidades systemd habilitadas":       Media,
	"Binários SUID/SGID":                 Alta,
	"ld.so.preload":                      Critica,
	"Portas em escuta":                   Media,
	"Executáveis de processos":           Baixa,
	"Programas instalados":               Baixa,
	"Pacotes instalados":                 Baixa,
	"Módulos do kernel":                  Media,
	"Arquivo hosts":                      Media,
	"Executáveis em pastas temporárias":  Media,
	"Arquivos de inicialização do shell": Alta,
}

func inventariar(c *Coleta) inventario {
	inv := inventario{}
	if c.SO() == "windows" {
		for _, r := range c.CSV("contas/administradores.csv") {
			inv.add("Administradores", "contas/administradores.csv", r["Name"])
		}
		for _, r := range c.CSV("contas/usuarios_locais.csv") {
			inv.add("Contas locais", "contas/usuarios_locais.csv", r["Name"])
		}
		for _, r := range c.CSV("persistencia/run_keys.csv") {
			inv.add("Chaves Run e Winlogon", "persistencia/run_keys.csv", r["Chave"]+" | "+r["Valor"]+" = "+r["Dados"])
		}
		for _, r := range c.CSV("persistencia/servicos.csv") {
			inv.add("Serviços", "persistencia/servicos.csv", r["Name"]+" | "+r["PathName"])
		}
		for _, r := range c.CSV("persistencia/tarefas_detalhe.csv") {
			inv.add("Tarefas agendadas", "persistencia/tarefas_detalhe.csv", r["Caminho"]+r["Nome"]+" | "+r["Acoes"])
		}
		for _, l := range c.Linhas("persistencia/wmi_subscriptions.txt") {
			if strings.HasPrefix(l, "Name ") || strings.HasPrefix(l, "CommandLineTemplate") || strings.HasPrefix(l, "Query ") {
				inv.add("Assinaturas WMI", "persistencia/wmi_subscriptions.txt", l)
			}
		}
		for _, l := range c.Linhas("sistema/defender.txt") {
			if strings.HasPrefix(l, "Exclusion") {
				inv.add("Exclusões do Defender", "sistema/defender.txt", l)
			}
		}
		for _, r := range c.CSV("sistema/programas.csv") {
			inv.add("Programas instalados", "sistema/programas.csv", r["DisplayName"]+" "+r["DisplayVersion"])
		}
		procs := processosWindows(c)
		for _, pr := range procs {
			if !c.ehOColetor(pr.hash) {
				inv.add("Executáveis de processos", "processos/processos.csv", strings.ToLower(pr.caminho))
			}
		}
		for _, l := range c.Linhas("rede/netstat_ano.txt") {
			f := strings.Fields(l)
			if len(f) == 5 && f[0] == "TCP" && (strings.HasSuffix(f[2], ":0")) {
				inv.add("Portas em escuta", "rede/netstat_ano.txt", f[1]+" | "+strings.ToLower(procs[f[4]].caminho))
			}
		}
		for _, r := range c.CSV("arquivos/temporarios.csv") {
			if extExecutavelWindows.MatchString(r["caminho"]) && !c.ehOColetor(r["sha256"]) {
				inv.add("Executáveis em pastas temporárias", "arquivos/temporarios.csv", r["caminho"]+" | "+r["sha256"])
			}
		}
		for _, f := range c.Arquivos("arquivos/*") {
			if strings.Contains(strings.ToLower(f), "start menu/programs/startup/") {
				inv.add("Pasta Inicializar", f, f)
			}
		}
		for _, f := range c.Arquivos("arquivos/*/Windows/System32/drivers/etc/hosts") {
			for _, l := range c.Linhas(f) {
				if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
					inv.add("Arquivo hosts", f, t)
				}
			}
		}
		return inv
	}

	// Linux
	for _, l := range c.Linhas("arquivos/etc/passwd") {
		f := strings.Split(l, ":")
		if len(f) >= 7 && !strings.HasSuffix(f[6], "nologin") && !strings.HasSuffix(f[6], "/false") {
			inv.add("Contas com shell", "arquivos/etc/passwd", f[0]+" (uid "+f[2]+", "+f[6]+")")
		}
	}
	for _, l := range c.Linhas("arquivos/etc/group") {
		f := strings.Split(l, ":")
		if len(f) == 4 && (f[0] == "sudo" || f[0] == "wheel" || f[0] == "root" || f[0] == "adm" || f[0] == "docker") {
			for _, u := range strings.Split(f[3], ",") {
				inv.add("Grupos privilegiados", "arquivos/etc/group", f[0]+": "+u)
			}
		}
	}
	for _, g := range []string{"arquivos/root/.ssh/authorized_keys*", "arquivos/home/*/.ssh/authorized_keys*"} {
		for _, f := range c.Arquivos(g) {
			for _, l := range c.Linhas(f) {
				if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
					inv.add("Chaves SSH autorizadas", f, f[len("arquivos"):]+": "+resumir(t, 60)+" "+lastField(t))
				}
			}
		}
	}
	for _, g := range []string{"arquivos/etc/crontab", "arquivos/etc/cron.*/*", "arquivos/var/spool/cron/*", "arquivos/var/spool/cron/crontabs/*"} {
		for _, f := range c.Arquivos(g) {
			for _, l := range c.Linhas(f) {
				if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
					inv.add("Entradas de cron", f, f[len("arquivos"):]+": "+t)
				}
			}
		}
	}
	for _, f := range c.Arquivos("arquivos/etc/systemd/system/*") {
		e, _ := c.Entrada(f)
		inv.add("Unidades systemd locais", f, f[len("arquivos"):]+" (sha256 "+e.SHA256[:min(12, len(e.SHA256))]+")")
	}
	for _, l := range c.Linhas("persistencia/systemd_unit_files.txt") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[1] == "enabled" {
			inv.add("Unidades systemd habilitadas", "persistencia/systemd_unit_files.txt", f[0])
		}
	}
	for _, l := range c.Linhas("arquivos/suid_sgid.txt") {
		f := strings.Fields(l)
		if len(f) >= 7 {
			inv.add("Binários SUID/SGID", "arquivos/suid_sgid.txt", strings.Join(f[6:], " "))
		}
	}
	for _, f := range c.Arquivos("arquivos/etc/ld.so.preload") {
		for _, l := range c.Linhas(f) {
			inv.add("ld.so.preload", f, l)
		}
	}
	for _, g := range []string{"arquivos/etc/profile", "arquivos/etc/profile.d/*", "arquivos/etc/bash.bashrc", "arquivos/etc/rc.local", "arquivos/root/.bashrc", "arquivos/root/.profile", "arquivos/home/*/.bashrc", "arquivos/home/*/.profile"} {
		for _, f := range c.Arquivos(g) {
			e, _ := c.Entrada(f)
			inv.add("Arquivos de inicialização do shell", f, f[len("arquivos"):]+" (sha256 "+e.SHA256[:min(12, len(e.SHA256))]+")")
		}
	}
	porPID := map[string]string{}
	for _, r := range c.CSV("processos/processos_proc.csv") {
		porPID[r["pid"]] = r["exe"]
		if r["exe"] != "" && !c.ehOColetor(r["sha256_exe"]) {
			inv.add("Executáveis de processos", "processos/processos_proc.csv", strings.TrimSuffix(r["exe"], " (deleted)"))
		}
	}
	for _, r := range c.CSV("rede/conexoes_proc.csv") {
		if r["estado"] == "LISTEN" || (strings.HasPrefix(r["protocolo"], "udp") && r["estado"] == "UNCONN") {
			inv.add("Portas em escuta", "rede/conexoes_proc.csv", r["protocolo"]+" "+r["endereco_local"]+":"+r["porta_local"]+" | "+porPID[r["pid"]])
		}
	}
	for _, l := range c.Linhas("sistema/pacotes.txt") {
		inv.add("Pacotes instalados", "sistema/pacotes.txt", l)
	}
	for _, l := range c.Linhas("sistema/modules.txt") {
		if f := strings.Fields(l); len(f) > 0 {
			inv.add("Módulos do kernel", "sistema/modules.txt", f[0])
		}
	}
	for _, r := range c.CSV("arquivos/temporarios.csv") {
		if strings.HasPrefix(r["modo"], "-") && strings.Contains(r["modo"], "x") && !c.ehOColetor(r["sha256"]) {
			inv.add("Executáveis em pastas temporárias", "arquivos/temporarios.csv", r["caminho"]+" | "+r["sha256"])
		}
	}
	return inv
}

func lastField(s string) string {
	f := strings.Fields(s)
	if len(f) == 0 {
		return ""
	}
	return f[len(f)-1]
}

// Comparar devolve as mudanças da coleta atual em relação à base.
func Comparar(base, atual *Coleta) []Mudanca {
	ib, ia := inventariar(base), inventariar(atual)
	var out []Mudanca
	cats := map[string]bool{}
	for k := range ib {
		cats[k] = true
	}
	for k := range ia {
		cats[k] = true
	}
	for cat := range cats {
		peso := pesoCategoria[cat]
		for item, arq := range ia[cat] {
			if _, ok := ib[cat][item]; !ok {
				out = append(out, Mudanca{cat, "novo", item, arq, peso})
			}
		}
		for item, arq := range ib[cat] {
			if _, ok := ia[cat][item]; !ok {
				out = append(out, Mudanca{cat, "removido", item, arq, Info})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Peso != out[j].Peso {
			return out[i].Peso > out[j].Peso
		}
		if out[i].Categoria != out[j].Categoria {
			return out[i].Categoria < out[j].Categoria
		}
		if out[i].Tipo != out[j].Tipo {
			return out[i].Tipo < out[j].Tipo
		}
		return out[i].Item < out[j].Item
	})
	return out
}

// achadosDeMudancas transforma itens novos de persistência e contas em achados.
func achadosDeMudancas(ms []Mudanca) []Achado {
	porCat := map[string][]Mudanca{}
	for _, m := range ms {
		if m.Tipo == "novo" && m.Peso >= Media {
			porCat[m.Categoria] = append(porCat[m.Categoria], m)
		}
	}
	var as []Achado
	for cat, lista := range porCat {
		a := novo("base.novo", lista[0].Peso, "linha_de_base", "",
			cat+": "+itens(len(lista))+" desde a linha de base",
			"Estes itens não existiam quando a máquina estava saudável. Mudanças em contas, persistência e portas de rede depois de um incidente são o primeiro lugar para procurar o que o invasor deixou.",
			"Confirme cada item com a equipe responsável pela máquina. O que não tiver explicação deve ser tratado como malicioso.")
		a.NovoNaBase = true
		for i, m := range lista {
			if i == 20 {
				a = a.com(m.Arquivo, "... e mais "+itoa(len(lista)-20))
				break
			}
			a = a.com(m.Arquivo, m.Item)
		}
		as = append(as, a)
	}
	return as
}

func itens(n int) string {
	if n == 1 {
		return "1 item novo"
	}
	return itoa(n) + " itens novos"
}
