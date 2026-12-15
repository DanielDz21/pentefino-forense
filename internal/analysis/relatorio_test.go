package analysis

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

// resultadoGrande monta um resultado com n eventos na linha do tempo e alguns
// achados de origens diferentes.
func resultadoGrande(n int) *Resultado {
	t0 := time.Date(2027, 1, 10, 3, 0, 0, 0, time.UTC)
	fontes := []string{"Security.evtx", "Prefetch", "USN", "Sigma", "Processos"}
	r := &Resultado{Ferramenta: "pentefino teste", GeradoEm: t0, Contagem: map[string]int{}}
	r.Coleta = &evidence.Manifest{Hostname: "ALVO", CaseID: "TESTE", OS: "windows"}
	for i := 0; i < n; i++ {
		e := Evento{Horario: t0.Add(time.Duration(i) * 13 * time.Second), Fonte: fontes[i%len(fontes)], Tipo: "tipo" + fmt.Sprint(i%7),
			Descricao: fmt.Sprintf(`evento %d <b>com marcação</b> C:\Users\ana\arquivo%d.exe`, i, i)}
		if i%3 == 0 {
			e.Arquivo = "logs/evtx/Security.evtx"
		}
		if i%500 == 0 {
			e.Destaque, e.Nivel = true, "alta"
		}
		r.Eventos = append(r.Eventos, e)
	}
	h := t0.Add(2 * time.Hour)
	r.Achados = []Achado{
		{Regra: "win.processo.suspeito", Severidade: Alta, Titulo: "Processo com linha de comando suspeita", Tecnica: "T1059.001", TecnicaNome: "PowerShell", Categoria: "execucao", Horario: &h,
			Explicacao: "explicação", Recomendacao: "recomendação", Evidencias: []Evidencia{{Arquivo: "volateis/processos.csv", Trecho: "powershell -enc AAAA"}}},
		{Regra: "sigma.abc", Severidade: Media, Titulo: "Detecção Sigma", Tecnica: "T1543.003", Categoria: "sigma", Sigma: &FonteSigma{ID: "abc", Autor: "autor"}},
		{Regra: "base.novo", Severidade: Baixa, Titulo: "Item novo desde a linha de base", Categoria: "linha_de_base"},
		{Regra: "equipe.minha", Severidade: Info, Titulo: "Regra da equipe", Categoria: "contas"},
	}
	return r
}

var reDadosLT = regexp.MustCompile(`(?s)<script type="application/json" id="lt-dados">(.*?)</script>`)

func dadosDoHTML(t *testing.T, html string) dadosLinhaDoTempo {
	t.Helper()
	m := reDadosLT.FindStringSubmatch(html)
	if m == nil {
		t.Fatal("relatório sem os dados da linha do tempo")
	}
	var d dadosLinhaDoTempo
	if err := json.Unmarshal([]byte(m[1]), &d); err != nil {
		t.Fatalf("dados da linha do tempo não são JSON: %v", err)
	}
	return d
}

// A linha do tempo inteira vai para o relatório: 100 mil eventos, sem corte,
// no formato compacto, e nada do que veio da máquina sai como marcação HTML.
func TestRelatorioComCemMilEventos(t *testing.T) {
	r := resultadoGrande(100000)
	var html bytes.Buffer
	if err := r.HTML(&html); err != nil {
		t.Fatal(err)
	}
	s := html.String()
	d := dadosDoHTML(t, s)
	if len(d.Eventos) != 100000 || len(d.Fontes) != 5 || len(d.Tipos) != 7 || len(d.Arquivos) != 1 || len(d.Niveis) != 1 {
		t.Fatalf("%d eventos, %d fontes, %d tipos, %d arquivos, %d níveis", len(d.Eventos), len(d.Fontes), len(d.Tipos), len(d.Arquivos), len(d.Niveis))
	}
	if strings.Contains(s, "foram omitidos") || strings.Contains(s, "<b>com marcação</b>") {
		t.Error("relatório cortou eventos ou deixou passar marcação vinda dos dados")
	}
	// primeiro evento: destaque, com arquivo e nível; segundo: só os quatro campos
	e0, e1 := d.Eventos[0], d.Eventos[1]
	if len(e0) != 7 || e0[0].(float64) != float64(r.Eventos[0].Horario.Unix()) || d.Fontes[int(e0[1].(float64))] != "Security.evtx" ||
		e0[4].(float64) != 1 || d.Niveis[int(e0[5].(float64))-1] != "alta" || e0[6].(float64) != 1 || len(e1) != 4 {
		t.Errorf("formato dos eventos: %v | %v", e0, e1)
	}
	if por := float64(html.Len()) / 100000; por > 200 {
		t.Errorf("relatório com %.0f bytes por evento; o formato compacto deveria ficar abaixo de 200", por)
	}
	for _, trecho := range []string{`data-tec="T1059.001" data-cat="execucao" data-ori="regra do Pente-fino"`, `data-ori="Sigma"`, `data-ori="linha de base"`,
		`data-ori="regra da equipe"`, `id="fa-busca"`, `class="na-linha" data-t="` + fmt.Sprint(r.Achados[0].Horario.Unix()) + `"`, `id="lt-zoom"`} {
		if !strings.Contains(s, trecho) {
			t.Errorf("relatório sem %q", trecho)
		}
	}
	if p := os.Getenv("PENTEFINO_RELATORIO_GRANDE"); p != "" { // para a conferência no navegador
		if err := os.WriteFile(p, html.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// Acima do limite ficam os destaques e os eventos mais recentes, em ordem.
func TestRelatorioAcimaDoLimite(t *testing.T) {
	r := resultadoGrande(limiteEventosHTML + 1000)
	var html bytes.Buffer
	if err := r.HTML(&html); err != nil {
		t.Fatal(err)
	}
	d := dadosDoHTML(t, html.String())
	if len(d.Eventos) != limiteEventosHTML || !strings.Contains(html.String(), "1000 eventos mais antigos foram omitidos") {
		t.Fatalf("%d eventos no relatório", len(d.Eventos))
	}
	if d.Eventos[0][0].(float64) != float64(r.Eventos[0].Horario.Unix()) || len(d.Eventos[0]) != 7 {
		t.Errorf("o destaque mais antigo deveria ter ficado: %v", d.Eventos[0])
	}
	for i := 1; i < len(d.Eventos); i++ {
		if d.Eventos[i][0].(float64) < d.Eventos[i-1][0].(float64) {
			t.Fatalf("eventos fora de ordem na posição %d", i)
		}
	}
}

func TestRelatorioSemEventos(t *testing.T) {
	r := resultadoGrande(0)
	var html bytes.Buffer
	if err := r.HTML(&html); err != nil {
		t.Fatal(err)
	}
	if d := dadosDoHTML(t, html.String()); len(d.Eventos) != 0 || d.Fontes == nil {
		t.Errorf("dados vazios: %+v", d)
	}
}
