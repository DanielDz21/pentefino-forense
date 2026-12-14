package analysis

import (
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/srum"
)

// Um SRUDB.dat real de máquina sem incidente (origem em
// internal/artefatos/srum/testdata/LEIAME.md): o resumo sai, nenhum achado sai.
func TestSRUMRealSemAchado(t *testing.T) {
	f, err := os.Open("../artefatos/srum/testdata/SRUDB_win10.dat.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, _ := gzip.NewReader(f)
	banco, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	col := coletaFalsaSO(t, "windows", "srum", map[string]string{"arquivos/C/Windows/System32/sru/SRUDB.dat": string(banco)})
	r, err := Analisar(col, Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	u := r.Windows.Rede
	if u == nil || u.Amostras != 96 || u.Enviados != 30915348 || u.Recebidos != 2411566640 || u.Sujo || len(u.Programas) != maxProgramasNoResumo ||
		!u.Inicio.Equal(time.Date(2022, 3, 10, 16, 35, 0, 0, time.UTC)) || !u.Fim.Equal(time.Date(2022, 3, 10, 21, 10, 0, 0, time.UTC)) {
		t.Fatalf("resumo do SRUM: %+v", u)
	}
	if p := u.Programas[0]; p.Enviados < u.Programas[1].Enviados || strings.HasPrefix(strings.ToLower(p.Programa), `\device\`) {
		t.Errorf("programa que mais enviou: %+v", p)
	}
	for _, a := range r.Achados {
		if strings.HasPrefix(a.Regra, "win.srum.") {
			t.Errorf("máquina sem incidente não devia ter achado do SRUM: %s", a.Titulo)
		}
	}
	saida := t.TempDir()
	if _, err := r.Gravar(saida, col); err != nil {
		t.Fatal(err)
	}
	g, err := os.Open(filepath.Join(saida, "uso_de_rede.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	linhas, err := csv.NewReader(g).ReadAll()
	if err != nil || len(linhas) != 97 || linhas[0][0] != "horario_utc" || linhas[2][4] != "1883" || linhas[2][3] != "S-1-5-21-2212929841-2730996645-2649195864-1000" {
		t.Errorf("uso_de_rede.csv: %d linhas, erro %v", len(linhas), err)
	}
	var html bytes.Buffer
	if err := r.HTML(&html); err != nil || !strings.Contains(html.String(), `id="rede"`) || !strings.Contains(html.String(), "29,5 MB enviados e 2,2 GB recebidos") {
		t.Errorf("relatório sem a seção de uso de rede (erro %v)", err)
	}
}

func TestRegrasDoSRUM(t *testing.T) {
	t0 := time.Date(2027, 1, 10, 2, 0, 0, 0, time.UTC)
	const mb = 1 << 20
	am := func(h int, prog string, env, rec int64) srum.UsoRede {
		return srum.UsoRede{Horario: t0.Add(time.Duration(h) * time.Hour), Programa: prog, TipoPrograma: "programa", Usuario: "S-1-5-21-1-2-3-1001", Enviados: env, Recebidos: rec}
	}
	amostras := []srum.UsoRede{
		am(0, `\device\harddiskvolume3\users\ana\appdata\local\temp\svc.exe`, 80*mb, mb),
		am(1, `\Device\HarddiskVolume3\Users\ana\AppData\Local\Temp\svc.exe`, 70*mb, mb),                      // soma 150 MB: pasta suspeita
		am(0, `\device\harddiskvolume3\users\ana\appdata\local\temp\pequeno.exe`, 5*mb, mb),                   // pouco
		am(0, `\device\harddiskvolume3\program files\rclone\rclone.exe`, 900*mb, 2*mb),                        // ferramenta de transferência
		am(0, `\device\harddiskvolume3\windows\system32\curl.exe`, 50*mb, mb),                                 // utilitário do sistema: nome não basta
		am(0, `\device\harddiskvolume3\program files\backup\agente.exe`, 3000*mb, 10*mb),                      // envio volumoso
		am(0, `\device\harddiskvolume3\program files\google\chrome\application\chrome.exe`, 3000*mb, 9000*mb), // recebeu mais do que enviou
		am(0, `\device\harddiskvolume3\users\ana\appdata\local\temp\mpam-1a2b3c4d.exe`, 500*mb, mb),           // atualização do Defender
		{Horario: t0, Programa: "BITS", TipoPrograma: "serviço", Enviados: 5000 * mb},                         // serviço: fora das regras
	}
	u, as, linha := resumirRede(amostras, "arquivos/C/Windows/System32/sru/SRUDB.dat")
	regras := map[string]Achado{}
	for _, a := range as {
		regras[a.Regra+"|"+baseNome(a.Evidencias[0].Trecho[:strings.Index(a.Evidencias[0].Trecho, ":")])] = a
	}
	if len(as) != 3 {
		t.Fatalf("esperava 3 achados, vieram %d: %v", len(as), regras)
	}
	a, ok := regras["win.srum.envio_de_pasta_suspeita|svc.exe"]
	if !ok || a.Severidade != Alta || a.Categoria != "exfiltracao" || !strings.Contains(a.Titulo, "150 MB") || a.Horario == nil || !a.Horario.Equal(t0) ||
		len(a.Arquivos) != 1 || a.Arquivos[0] != `\users\ana\appdata\local\temp\svc.exe` {
		t.Errorf("pasta suspeita: %+v", a)
	}
	if a, ok := regras["win.srum.ferramenta_de_transferencia|rclone.exe"]; !ok || a.Severidade != Alta || a.Tecnica != "T1567" || !strings.Contains(a.Titulo, "900 MB") {
		t.Errorf("ferramenta de transferência: %+v", a)
	}
	if a, ok := regras["win.srum.envio_volumoso|agente.exe"]; !ok || a.Severidade != Media || !strings.Contains(a.Titulo, "2,9 GB") {
		t.Errorf("envio volumoso: %+v", a)
	}
	if u.Total != 8 || u.Programas[0].Programa != "BITS" || u.Amostras != 9 {
		t.Errorf("resumo: %d programas, primeiro %q", u.Total, u.Programas[0].Programa)
	}
	if len(linha) != 5 { // amostras de 100 MB ou mais: rclone, agente, chrome, mpam e BITS
		t.Errorf("linha do tempo: %d eventos", len(linha))
	}
}

func TestTamanhoLegivel(t *testing.T) {
	for n, quer := range map[int64]string{0: "0 B", 999: "999 B", 1536: "1,5 KB", 150 << 20: "150 MB", 1288490189: "1,2 GB", 5 << 40: "5,0 TB", -3: "0 B"} {
		if got := tamanhoLegivel(n); got != quer {
			t.Errorf("%d: %q, esperado %q", n, got, quer)
		}
	}
}
