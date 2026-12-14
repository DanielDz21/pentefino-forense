package analysis

import (
	"strings"
	"testing"
)

// O PowerShell que a coleta abre para listar processos aparece na própria
// lista, com comando codificado: descendente do coletor não é achado.
func TestProcessosDoColetor(t *testing.T) {
	procs := map[string]processoWin{
		"100": {pid: "100", ppid: "50", nome: "pentefino.exe", hash: "ABC"},
		"110": {pid: "110", ppid: "100", nome: "powershell.exe", hash: "P"},
		"120": {pid: "120", ppid: "110", nome: "conhost.exe", hash: "C"},
		"200": {pid: "200", ppid: "50", nome: "powershell.exe", hash: "P"},
		"0":   {pid: "0", ppid: "0", nome: "Idle"},
	}
	seus := processosDoColetor(procs, "abc")
	if !seus["100"] || !seus["110"] || !seus["120"] || seus["200"] || seus["0"] || len(seus) != 3 {
		t.Errorf("processos do coletor: %v", seus)
	}
	if n := len(processosDoColetor(procs, "")); n != 0 {
		t.Errorf("sem hash do coletor nada é dele: %d", n)
	}
}

// Conta, grupo e serviço criados pelo instalador do Windows viram informativos;
// os mesmos eventos fora da janela da instalação continuam como achado, e
// serviço em pasta suspeita nunca é rebaixado.
func TestEventosDaInstalacaoDoWindows(t *testing.T) {
	ev := func(quando, log, id, dados string) string {
		return quando + "," + log + "," + id + ",,,\"" + dados + "\",\n"
	}
	eventos := cabEventos +
		ev("2026-12-15T03:33:01.0000000Z", "Security", "4720", "lab | ALVO | S-1-5-21-1-1000 | S-1-5-18") +
		ev("2026-12-15T03:33:02.0000000Z", "Security", "4732", "- | S-1-5-21-1-1000 | Administrators | Builtin | S-1-5-32-544 | S-1-5-18") +
		ev("2026-12-15T03:57:40.0000000Z", "System", "7045", `WPD File System driver | \SystemRoot\system32\DRIVERS\WUDFRd.sys | kernel mode driver | demand start |`) +
		ev("2026-12-15T03:40:00.0000000Z", "System", "7045", `Atualizador | C:\Users\Public\x.exe | user mode service | auto start | LocalSystem`) +
		ev("2026-12-20T10:00:00.0000000Z", "Security", "4720", "intruso | ALVO | S-1-5-21-1-1005 | S-1-5-21-1-1000") +
		ev("2026-12-20T10:00:05.0000000Z", "Security", "4732", "- | S-1-5-21-1-1005 | Administrators | Builtin | S-1-5-32-544 | S-1-5-21-1-1000")
	analisar := func(arqs map[string]string) map[string]Severidade {
		r, err := Analisar(coletaFalsaSO(t, "windows", "instalacao", arqs), Opcoes{SemSigma: true}, "teste")
		if err != nil {
			t.Fatal(err)
		}
		sev := map[string]Severidade{}
		for _, a := range r.Achados {
			chave := a.Regra + "|" + a.Titulo + "|"
			if a.Horario != nil {
				chave += a.Horario.Format("2006-01-02")
			}
			sev[chave] = a.Severidade
		}
		return sev
	}
	achar := func(sev map[string]Severidade, pedaco string) Severidade {
		t.Helper()
		for k, s := range sev {
			antes, depois, _ := strings.Cut(pedaco, "|")
			if strings.Contains(k, antes) && strings.Contains(k, depois) {
				return s
			}
		}
		t.Fatalf("achado %q não veio: %v", pedaco, sev)
		return Info
	}
	com := analisar(map[string]string{"logs/eventos_chave.csv": eventos, "sistema/instalacao.txt": "\ufeff2026-12-15T03:33:09.0000000Z\r\n"})
	for pedaco, quer := range map[string]Severidade{
		"conta_criada|Conta de usuário criada: lab":     Info,
		"grupo_privilegiado|2026-12-15":                 Info,
		"WPD File System driver":                        Info,
		"Serviço instalado: Atualizador":                Alta,
		"conta_criada|Conta de usuário criada: intruso": Media,
		"grupo_privilegiado|2026-12-20":                 Alta,
	} {
		if got := achar(com, pedaco); got != quer {
			t.Errorf("%s: %s, queria %s", pedaco, got, quer)
		}
	}
	// coleta antiga, sem a data de instalação: nada é rebaixado
	sem := analisar(map[string]string{"logs/eventos_chave.csv": eventos})
	if got := achar(sem, "conta_criada|Conta de usuário criada: lab"); got != Media {
		t.Errorf("sem a data de instalação a conta criada devia continuar média: %s", got)
	}
	if got := achar(sem, "grupo_privilegiado|2026-12-15"); got != Alta {
		t.Errorf("sem a data de instalação a inclusão em Administradores devia continuar alta: %s", got)
	}
}
