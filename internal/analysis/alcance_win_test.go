package analysis

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/usn"
)

// diarioDeCifragem monta um diário USN com seis pastas de usuário e, em cada
// uma, arquivos de vários tipos renomeados para a extensão dada, mais uma nota
// criada em cada pasta.
func diarioDeCifragem(t0 time.Time, porPasta int, novaExt, nota string) []byte {
	var j bytes.Buffer
	j.Write(make([]byte, 4096))
	j.Write(registroUSN(100, 5, t0.Add(-48*time.Hour), usn.Criacao|usn.Fechamento, true, "Users"))
	j.Write(registroUSN(101, 100, t0.Add(-48*time.Hour), usn.Criacao|usn.Fechamento, true, "ana"))
	tipos := []string{".docx", ".xlsx", ".pdf", ".jpg", ".sql"}
	ent := uint64(1000)
	for p := 0; p < 6; p++ {
		pasta := uint64(200 + p)
		j.Write(registroUSN(pasta, 101, t0.Add(-47*time.Hour), usn.Criacao|usn.Fechamento, true, fmt.Sprintf("Pasta%d", p)))
		for i := 0; i < porPasta; i++ {
			nome := fmt.Sprintf("arquivo%03d%s", i, tipos[i%len(tipos)])
			quando := t0.Add(time.Duration(p*porPasta+i) * time.Second)
			j.Write(registroUSN(ent, pasta, quando, usn.NomeAntigo, false, nome))
			j.Write(registroUSN(ent, pasta, quando, usn.NomeNovo|usn.Fechamento, false, nome+novaExt))
			ent++
		}
		if nota != "" {
			j.Write(registroUSN(ent, pasta, t0.Add(time.Duration(p)*time.Minute), usn.Criacao|usn.Fechamento, false, nota))
			ent++
		}
	}
	return j.Bytes()
}

func analisarDiario(t *testing.T, diario []byte) *Resultado {
	t.Helper()
	col := coletaFalsaSO(t, "windows", "alcance", map[string]string{"arquivos/C/$Extend/$UsnJrnl%3A$J": string(diario)})
	r, err := Analisar(col, Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAlcanceDaCifragem(t *testing.T) {
	t0 := time.Date(2027, 1, 10, 3, 0, 0, 0, time.UTC)
	r := analisarDiario(t, diarioDeCifragem(t0, 50, ".PENTEFINOLAB", "LEIA-ME-PENTEFINO-LAB.txt"))
	x := r.Windows.Alcance
	if x == nil {
		t.Fatal("alcance não medido")
	}
	if x.Extensao != ".pentefinolab" || x.Arquivos != 300 || x.Pastas != 6 || !x.Inicio.Equal(t0) || !x.Fim.Equal(t0.Add(299*time.Second)) {
		t.Errorf("alcance: %+v", x)
	}
	if !x.InicioNoDiario || len(x.Usuarios) != 1 || x.Usuarios[0] != "ana" || x.Duracao() != "4 minutos" {
		t.Errorf("início coberto %v, usuários %v, duração %q", x.InicioNoDiario, x.Usuarios, x.Duracao())
	}
	if len(x.Tipos) != 5 || x.Tipos[0].Arquivos != 60 || len(x.PastasAtingidas) != 6 || x.PastasAtingidas[0] != (ContagemAlcance{`C:\Users\ana\Pasta0`, 50}) {
		t.Errorf("tipos %v, pastas %v", x.Tipos, x.PastasAtingidas)
	}
	if x.Nota != "" {
		t.Errorf("nota aceita com seis pastas, abaixo do mínimo de dez: %+v", x)
	}
	as := achadosDe(r, "win.ransomware.cifragem_em_massa")
	if len(as) != 1 {
		t.Fatalf("achados de cifragem: %d", len(as))
	}
	a := as[0]
	if a.Severidade != Critica || a.Tecnica != "T1486" || a.TecnicaNome == "" || a.Horario == nil || !a.Horario.Equal(t0) ||
		!strings.Contains(a.Titulo, "300 arquivos") || !strings.Contains(a.Titulo, ".pentefinolab") {
		t.Errorf("achado: %+v", a)
	}
	var html, anpd, pdf bytes.Buffer
	if err := r.HTML(&html); err != nil {
		t.Fatal(err)
	}
	for _, trecho := range []string{`id="alcance"`, "300, em 6 pasta(s)", "<code>.pentefinolab</code>", `C:\Users\ana\Pasta0`, "vssadmin list shadows", "2027-01-10 03:00:00"} {
		if !strings.Contains(html.String(), trecho) {
			t.Errorf("relatório sem %q", trecho)
		}
	}
	if err := r.ComunicadoANPD(&anpd); err != nil {
		t.Fatal(err)
	}
	for _, trecho := range []string{"300 arquivos, em 6 pastas", "`.pentefinolab`", "2027-01-10 03:00 UTC", "Perfis de usuário atingidos: ana", "usn.csv"} {
		if !strings.Contains(anpd.String(), trecho) {
			t.Errorf("rascunho ANPD sem %q", trecho)
		}
	}
	if err := r.PDF(&pdf, "alcance.zip"); err != nil || pdf.Len() == 0 {
		t.Errorf("PDF: %v", err)
	}
	if saida := os.Getenv("PENTEFINO_GUARDAR_RELATORIO"); saida != "" {
		os.WriteFile(saida+"/relatorio.html", html.Bytes(), 0o644)
		os.WriteFile(saida+"/anpd.md", anpd.Bytes(), 0o644)
		os.WriteFile(saida+"/relatorio.pdf", pdf.Bytes(), 0o644)
	}
	if r.Historia == nil || !strings.Contains(fmt.Sprint(r.Historia.Fases), "Dano") {
		t.Errorf("a história devia trazer a etapa de dano: %+v", r.Historia)
	}
}

func TestNotaDeResgate(t *testing.T) {
	t0 := time.Date(2027, 1, 10, 3, 0, 0, 0, time.UTC)
	var j bytes.Buffer
	j.Write(diarioDeCifragem(t0, 50, ".cifrado", ""))
	for p := 0; p < 12; p++ {
		pasta := uint64(5000 + p)
		j.Write(registroUSN(pasta, 101, t0.Add(-47*time.Hour), usn.Criacao|usn.Fechamento, true, fmt.Sprintf("Outra%d", p)))
		j.Write(registroUSN(uint64(6000+p), pasta, t0.Add(time.Duration(p)*time.Second), usn.Criacao|usn.Fechamento, false, "COMO-RECUPERAR.txt"))
	}
	r := analisarDiario(t, j.Bytes())
	x := r.Windows.Alcance
	if x == nil || x.Nota != "COMO-RECUPERAR.txt" || x.PastasComNota != 12 || x.CaminhoNota != `C:\Users\ana\Outra0\COMO-RECUPERAR.txt` {
		t.Fatalf("nota: %+v", x)
	}
	a := achadosDe(r, "win.ransomware.cifragem_em_massa")
	if len(a) != 1 || len(a[0].Arquivos) != 1 || a[0].Arquivos[0] != x.CaminhoNota {
		t.Errorf("o achado devia apontar a nota como arquivo suspeito: %+v", a)
	}
}

func TestCifragemPorCopiaEExclusao(t *testing.T) {
	t0 := time.Date(2027, 1, 10, 3, 0, 0, 0, time.UTC)
	var j bytes.Buffer
	j.Write(make([]byte, 4096))
	j.Write(registroUSN(100, 5, t0.Add(-48*time.Hour), usn.Criacao|usn.Fechamento, true, "Dados"))
	tipos := []string{".docx", ".xlsx", ".pdf", ".jpg"}
	for p := 0; p < 4; p++ {
		pasta := uint64(200 + p)
		j.Write(registroUSN(pasta, 100, t0.Add(-47*time.Hour), usn.Criacao|usn.Fechamento, true, fmt.Sprintf("Setor%d", p)))
		for i := 0; i < 30; i++ {
			nome := fmt.Sprintf("doc%02d%s", i, tipos[i%4])
			quando := t0.Add(time.Duration(p*30+i) * time.Second)
			j.Write(registroUSN(uint64(10000+p*100+i), pasta, quando, usn.Criacao|usn.Fechamento, false, nome+".x7k2"))
			j.Write(registroUSN(uint64(20000+p*100+i), pasta, quando.Add(time.Second), usn.Exclusao|usn.Fechamento, false, nome))
		}
	}
	x := analisarDiario(t, j.Bytes()).Windows.Alcance
	if x == nil || x.Extensao != ".x7k2" || x.Arquivos != 120 || x.Pastas != 4 || len(x.Usuarios) != 0 {
		t.Fatalf("alcance por cópia e exclusão: %+v", x)
	}
}

// Renomeações em massa que não são cifragem não podem virar achado.
func TestAlcanceSemFalsoPositivo(t *testing.T) {
	t0 := time.Date(2027, 1, 10, 3, 0, 0, 0, time.UTC)
	casos := map[string][]byte{
		"extensão comum (.bak)":           diarioDeCifragem(t0, 50, ".bak", ""),
		"poucos arquivos":                 diarioDeCifragem(t0, 10, ".cifrado", ""),
		"nota em poucas pastas, sem mais": diarioDeCifragem(t0, 0, ".cifrado", "LEIA-ME.txt"),
	}
	// um só tipo de arquivo, que não é dado de usuário: conversão em lote de um programa
	var j bytes.Buffer
	j.Write(make([]byte, 4096))
	for p := 0; p < 5; p++ {
		pasta := uint64(200 + p)
		j.Write(registroUSN(pasta, 5, t0.Add(-time.Hour), usn.Criacao|usn.Fechamento, true, fmt.Sprintf("Projeto%d", p)))
		for i := 0; i < 60; i++ {
			ent := uint64(1000 + p*100 + i)
			quando := t0.Add(time.Duration(i) * time.Second)
			j.Write(registroUSN(ent, pasta, quando, usn.NomeAntigo, false, fmt.Sprintf("bloco%02d.raw", i)))
			j.Write(registroUSN(ent, pasta, quando, usn.NomeNovo|usn.Fechamento, false, fmt.Sprintf("bloco%02d.proc7", i)))
		}
	}
	casos["um só tipo, sem dado de usuário"] = j.Bytes()
	// espalhado por semanas: sem rajada
	j.Reset()
	j.Write(make([]byte, 4096))
	tipos := []string{".docx", ".xlsx", ".pdf"}
	for p := 0; p < 5; p++ {
		pasta := uint64(200 + p)
		j.Write(registroUSN(pasta, 5, t0.Add(-time.Hour), usn.Criacao|usn.Fechamento, true, fmt.Sprintf("Pasta%d", p)))
		for i := 0; i < 40; i++ {
			ent := uint64(1000 + p*100 + i)
			quando := t0.Add(time.Duration(p*40+i) * 3 * time.Hour)
			j.Write(registroUSN(ent, pasta, quando, usn.NomeAntigo, false, fmt.Sprintf("a%02d%s", i, tipos[i%3])))
			j.Write(registroUSN(ent, pasta, quando, usn.NomeNovo|usn.Fechamento, false, fmt.Sprintf("a%02d%s.arquivado", i, tipos[i%3])))
		}
	}
	casos["sem rajada"] = j.Bytes()
	for nome, d := range casos {
		r := analisarDiario(t, d)
		if r.Windows.Alcance != nil || len(achadosDe(r, "win.ransomware.cifragem_em_massa"))+len(achadosDe(r, "win.ransomware.nota_em_varias_pastas")) != 0 {
			t.Errorf("%s: não devia medir alcance: %+v", nome, r.Windows.Alcance)
		}
	}
}

func TestNotaSemCifragemMedida(t *testing.T) {
	t0 := time.Date(2027, 1, 10, 3, 0, 0, 0, time.UTC)
	var j bytes.Buffer
	j.Write(make([]byte, 4096))
	for p := 0; p < 25; p++ {
		pasta := uint64(200 + p)
		j.Write(registroUSN(pasta, 5, t0.Add(-time.Hour), usn.Criacao|usn.Fechamento, true, fmt.Sprintf("Pasta%d", p)))
		j.Write(registroUSN(uint64(1000+p), pasta, t0.Add(time.Duration(p)*time.Second), usn.Criacao|usn.Fechamento, false, "RESTORE-FILES.hta"))
	}
	r := analisarDiario(t, j.Bytes())
	as := achadosDe(r, "win.ransomware.nota_em_varias_pastas")
	if len(as) != 1 || as[0].Severidade != Alta || r.Windows.Alcance == nil || r.Windows.Alcance.Arquivos != 0 || r.Windows.Alcance.PastasComNota != 25 {
		t.Fatalf("nota sem cifragem: %+v / %+v", as, r.Windows.Alcance)
	}
}

// Um diário real (trecho do $J de um Windows Server 2022, origem em
// internal/artefatos/usn/testdata/LEIAME.md) não pode gerar alcance.
func TestAlcanceEmDiarioRealSemCifragem(t *testing.T) {
	f, err := os.Open("../artefatos/usn/testdata/J_server2022_trecho.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	d, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	r := analisarDiario(t, d)
	if len(r.Windows.USN) != 1 || r.Windows.USN[0].Registros < 4000 {
		t.Fatalf("diário real não lido: %+v", r.Windows.USN)
	}
	if r.Windows.Alcance != nil {
		t.Errorf("alcance medido num diário sem cifragem: %+v", r.Windows.Alcance)
	}
}
