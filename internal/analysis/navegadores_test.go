package analysis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Os bancos em testdata/navegadores foram criados por lab/gerar_historico.py
// com o SQLite e o esquema do Chrome e do Firefox; o do Firefox tem os dados
// só no arquivo -wal, como num navegador aberto.
func TestHistoricoDeNavegadores(t *testing.T) {
	nd := filepath.Join("testdata", "navegadores")
	chrome := "arquivos/C/Users/ana/AppData/Local/Google/Chrome/User Data/Default/History"
	col := coletaFalsaSO(t, "windows", "nav", map[string]string{
		chrome: lerTeste(t, filepath.Join(nd, "History")),
		"arquivos/C/Users/ana/AppData/Roaming/Code/User/History": "isto não é de navegador",
	})
	r, err := Analisar(col, Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	if r.Navegadores == nil || r.Navegadores.Visitas != 3 || r.Navegadores.Downloads != 1 || len(r.Navegadores.Bancos) != 1 {
		t.Fatalf("resumo inesperado: %+v (avisos %v)", r.Navegadores, r.Avisos)
	}
	d := r.Downloads[0]
	quando := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	if d.URL != "https://pentefino-lab.example.com/ferramenta-lab.exe" || d.Destino != `C:\Users\Public\pentefino-lab\ferramenta-lab.exe` ||
		!d.Horario.Equal(quando) || !d.Fim.Equal(quando.Add(2*time.Second)) || d.Bytes != 4096 || d.Estado != "concluído" ||
		d.Navegador != "Chrome" || d.Usuario != "ana" || d.Perfil != "Default" || d.Origem != "https://pentefino-lab.example.com/baixar" ||
		d.SHA256 != "4b53af1c4eec930447c7aff87805c527fe4e290c3580118869ca8a7631966a32" {
		t.Errorf("download inesperado: %+v", d)
	}
	var regras []string
	for _, a := range r.Achados {
		if strings.HasPrefix(a.Regra, "nav.") {
			regras = append(regras, a.Regra+"/"+a.Severidade.String())
		}
	}
	if strings.Join(regras, ",") != "nav.download.programa/baixa" {
		t.Errorf("achados de navegação: %v", regras)
	}
	var linha []string
	for _, e := range r.Eventos {
		if e.Fonte == "navegador" {
			linha = append(linha, e.Horario.Format("15:04:05")+" "+e.Tipo)
		}
	}
	if strings.Join(linha, ",") != "11:50:00 página visitada,11:59:30 página visitada,12:00:00 página visitada,12:00:00 download" {
		t.Errorf("linha do tempo da navegação: %v", linha)
	}
	saida := t.TempDir()
	if _, err := r.Gravar(saida, col); err != nil {
		t.Fatal(err)
	}
	for nome, trecho := range map[string]string{"navegacao.csv": "ferramenta-lab.exe", "relatorio.html": "Navegadores: 1 download(s) e 3 visita(s)"} {
		b, err := os.ReadFile(filepath.Join(saida, nome))
		if err != nil || !strings.Contains(string(b), trecho) {
			t.Errorf("%s sem %q (erro %v)", nome, trecho, err)
		}
	}
}

func TestFirefoxComWalNoLinux(t *testing.T) {
	nd := filepath.Join("testdata", "navegadores")
	perfil := "arquivos/home/ana/.mozilla/firefox/abc.default-release/"
	arqs := map[string]string{
		perfil + "places.sqlite":     lerTeste(t, filepath.Join(nd, "places.sqlite")),
		perfil + "places.sqlite-wal": lerTeste(t, filepath.Join(nd, "places.sqlite-wal")),
	}
	r, err := Analisar(coletaFalsa(t, "ff", arqs), Opcoes{}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	if r.Navegadores == nil || r.Navegadores.Visitas != 3 || len(r.Downloads) != 1 {
		t.Fatalf("resumo inesperado: %+v (avisos %v)", r.Navegadores, r.Avisos)
	}
	d := r.Downloads[0]
	if d.Navegador != "Firefox" || d.Usuario != "ana" || d.Destino != "/home/ana/Downloads/ferramenta-lab.sh" || d.Bytes != 4096 ||
		d.Estado != "concluído" || d.Horario.Format(time.RFC3339) != "2027-01-10T12:00:00Z" || d.Fim.Format(time.RFC3339) != "2027-01-10T12:00:02Z" {
		t.Errorf("download do Firefox inesperado: %+v", d)
	}
	// Sem o -wal o banco está vazio: não há tabelas, e a análise só avisa.
	delete(arqs, perfil+"places.sqlite-wal")
	r2, err := Analisar(coletaFalsa(t, "ff2", arqs), Opcoes{}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	if len(r2.Downloads) != 0 {
		t.Errorf("sem o -wal não deveria haver downloads: %+v", r2.Downloads)
	}
}

func TestDownloadExecutadoESinalizado(t *testing.T) {
	t0 := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	ns := []Navegacao{
		{Horario: t0, Tipo: "download", Navegador: "Edge", URL: "https://x.test/a.exe", Destino: `C:\Users\ana\Downloads\a.exe`, Estado: "concluído"},
		{Horario: t0, Tipo: "download", Navegador: "Edge", URL: "https://x.test/b.zip", Destino: `C:\Users\ana\Downloads\b.zip`, Estado: "concluído", Sinalizado: "conteúdo perigoso"},
		{Horario: t0, Tipo: "download", Navegador: "Edge", URL: "https://x.test/c.pdf", Destino: `C:\Users\ana\Downloads\c.pdf`, Estado: "concluído"},
		{Horario: t0, Tipo: "download", Navegador: "Edge", URL: "https://x.test/antigo.exe", Destino: `C:\Users\ana\Downloads\antigo.exe`, Estado: "concluído"},
	}
	execs := []Execucao{
		{Horario: t0.Add(time.Minute), Fonte: "UserAssist", Caminho: `C:\Users\ana\Downloads\a.exe`},
		{Horario: t0.Add(-time.Hour), Fonte: "BAM", Caminho: `\Device\HarddiskVolume3\Users\ana\Downloads\antigo.exe`},
	}
	as, linha := analisarNavegacao(ns, execs)
	var regras []string
	for _, a := range as {
		regras = append(regras, a.Regra)
	}
	// antigo.exe rodou antes deste download: conta só como programa baixado.
	if strings.Join(regras, ",") != "nav.download.executado,nav.download.sinalizado,nav.download.programa" {
		t.Errorf("regras: %v", regras)
	}
	destaques := 0
	for _, e := range linha {
		if e.Destaque {
			destaques++
		}
	}
	if len(linha) != 4 || destaques != 2 {
		t.Errorf("%d eventos, %d destaques", len(linha), destaques)
	}
}
