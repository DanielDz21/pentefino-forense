package analysis

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/usn"
)

// registroUSN monta um USN_RECORD_V2 para os testes.
func registroUSN(entrada, pai uint64, quando time.Time, motivo uint32, dir bool, nome string) []byte {
	u := utf16.Encode([]rune(nome))
	tam := (60 + 2*len(u) + 7) &^ 7
	b := make([]byte, tam)
	le := binary.LittleEndian
	le.PutUint32(b, uint32(tam))
	le.PutUint16(b[4:], 2)
	le.PutUint64(b[8:], 1<<48|entrada)
	le.PutUint64(b[16:], 1<<48|pai)
	le.PutUint64(b[32:], uint64(quando.UnixNano()/100)+116444736000000000)
	le.PutUint32(b[40:], motivo)
	if dir {
		le.PutUint32(b[52:], usn.AtributoDiretorio)
	} else {
		le.PutUint32(b[52:], 0x20)
	}
	le.PutUint16(b[56:], uint16(2*len(u)))
	le.PutUint16(b[58:], 60)
	for i, c := range u {
		le.PutUint16(b[60+2*i:], c)
	}
	return b
}

func TestDiarioUSNAtalhosEJumpLists(t *testing.T) {
	t0 := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	var j bytes.Buffer
	j.Write(make([]byte, 4096)) // resto do trecho esparso
	j.Write(registroUSN(100, 5, t0, usn.Criacao|usn.Fechamento, true, "Users"))
	j.Write(registroUSN(101, 100, t0, usn.Criacao|usn.Fechamento, true, "Public"))
	j.Write(registroUSN(200, 101, t0.Add(time.Minute), usn.Criacao, false, "ferramenta.exe"))
	j.Write(registroUSN(200, 101, t0.Add(time.Minute), usn.Criacao|usn.DadosEstendidos|usn.Fechamento, false, "ferramenta.exe"))
	j.Write(registroUSN(201, 101, t0.Add(2*time.Minute), usn.Criacao|usn.Fechamento, false, "notas.txt"))
	j.Write(registroUSN(202, 101, t0.Add(3*time.Minute), usn.NomeAntigo, false, "baixado.tmp"))
	j.Write(registroUSN(202, 101, t0.Add(3*time.Minute), usn.NomeNovo|usn.Fechamento, false, "carga.ps1"))
	j.Write(registroUSN(200, 101, t0.Add(10*time.Minute), usn.Exclusao|usn.Fechamento, false, "ferramenta.exe"))
	j.Write(registroUSN(300, 999, t0.Add(11*time.Minute), usn.Exclusao|usn.Fechamento, false, "orfao.exe"))

	lnkDir := filepath.Join("..", "artefatos", "lnk", "testdata")
	jlDir := filepath.Join("..", "artefatos", "jumplist", "testdata")
	rec := "arquivos/C/Users/ana/AppData/Roaming/Microsoft/Windows/Recent/"
	col := coletaFalsaSO(t, "windows", "arq", map[string]string{
		"arquivos/C/$Extend/$UsnJrnl%3A$J": j.String(),
		rec + "relatorio.lnk":              lerTeste(t, filepath.Join(lnkDir, "remote.file.xp.lnk")),
		rec + "quebrado.lnk":               "isto não é um atalho",
		rec + "AutomaticDestinations/f01b4d95cf55d32a.automaticDestinations-ms": lerTeste(t, filepath.Join(jlDir, "Win10_f01b4d95cf55d32a.automaticDestinations-ms")),
		rec + "CustomDestinations/5afe4de1b92fc382.customDestinations-ms":       lerTeste(t, filepath.Join(jlDir, "dtformats_5afe4de1b92fc382.customDestinations-ms")),
	})
	r, err := Analisar(col, Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	w := r.Windows
	if len(w.USN) != 1 || w.USN[0].Registros != 9 || w.USN[0].Criados != 4 || w.USN[0].Apagados != 2 || w.USN[0].Renomeados != 1 || w.USN[0].SemCaminho != 1 {
		t.Fatalf("resumo do diário inesperado: %+v", w.USN)
	}
	porTipo := map[string]MudancaArquivo{}
	for _, m := range w.Mudancas {
		porTipo[m.Tipo+"|"+m.Caminho] = m
	}
	for _, k := range []string{`criado|C:\Users`, `criado|C:\Users\Public\ferramenta.exe`, `apagado|C:\Users\Public\ferramenta.exe`, `renomeado|C:\Users\Public\carga.ps1`, `apagado|?\orfao.exe`} {
		if _, ok := porTipo[k]; !ok {
			t.Errorf("mudança %q ausente; há %v", k, w.Mudancas)
		}
	}
	if m := porTipo[`renomeado|C:\Users\Public\carga.ps1`]; m.NomeAntigo != `C:\Users\Public\baixado.tmp` {
		t.Errorf("nome anterior da renomeação: %q", m.NomeAntigo)
	}

	// Linha do tempo: o programa criado e apagado aparece com as duas datas; o .txt não entra.
	var linha []string
	for _, e := range r.Eventos {
		if e.Fonte == "diário USN" {
			linha = append(linha, e.Horario.Format("15:04")+" "+e.Tipo+" "+e.Descricao)
		}
	}
	quer := []string{`12:01 arquivo criado C:\Users\Public\ferramenta.exe`, `12:03 arquivo renomeado C:\Users\Public\baixado.tmp -> C:\Users\Public\carga.ps1`,
		`12:10 arquivo apagado C:\Users\Public\ferramenta.exe`, `12:11 arquivo apagado ?\orfao.exe`}
	if strings.Join(linha, "\n") != strings.Join(quer, "\n") {
		t.Errorf("linha do tempo do diário:\n%s\nesperado:\n%s", strings.Join(linha, "\n"), strings.Join(quer, "\n"))
	}

	// Atalho recente e Jump Lists.
	fontes := map[string]int{}
	var remoto, temp *ArquivoRecente
	for i, x := range w.Recentes {
		fontes[x.Fonte]++
		if strings.HasSuffix(x.Destino, "JAVA.doc") {
			remoto = &w.Recentes[i]
		}
		if x.Destino == `C:\Temp` {
			temp = &w.Recentes[i]
		}
	}
	if fontes["atalho recente"] != 1 || fontes["Jump List"] != 9 || fontes["Jump List personalizada"] != 9 {
		t.Errorf("arquivos recentes por fonte: %v", fontes)
	}
	if remoto == nil || remoto.Usuario != "ana" || remoto.Maquina != "als-fichiers3" || remoto.TamanhoAlvo != 325120 {
		t.Errorf("atalho recente inesperado: %+v", remoto)
	}
	if temp == nil || temp.Aplicativo != "Explorador de Arquivos" || temp.Aberturas != 2 || temp.Horario.Format("2006-01-02 15:04:05") != "2015-11-24 20:31:34" {
		t.Errorf("item da Jump List inesperado: %+v", temp)
	}
	abertos := 0
	for _, e := range r.Eventos {
		if e.Tipo == "arquivo ou pasta aberto" {
			abertos++
		}
		if e.Tipo == "arquivo coletado modificado" && strings.Contains(e.Arquivo, "/Recent/") {
			t.Errorf("atalho não deveria entrar como arquivo coletado: %+v", e)
		}
	}
	if abertos != 9 {
		t.Errorf("%d eventos de arquivo aberto na linha do tempo; esperado 9 (itens da Jump List com data)", abertos)
	}
	avisou := false
	for _, a := range r.Avisos {
		if strings.Contains(a, "quebrado.lnk") {
			avisou = true
		}
	}
	if !avisou {
		t.Errorf("faltou o aviso do atalho inválido: %v", r.Avisos)
	}

	// Produtos gravados.
	saida := t.TempDir()
	if _, err := r.Gravar(saida, col); err != nil {
		t.Fatal(err)
	}
	for nome, trecho := range map[string]string{"usn.csv": `C:\Users\Public\ferramenta.exe`, "arquivos_recentes.csv": "Explorador de Arquivos",
		"relatorio.html": "Arquivos e pastas abertos pelos usuários"} {
		b, err := os.ReadFile(filepath.Join(saida, nome))
		if err != nil || !strings.Contains(string(b), trecho) {
			t.Errorf("%s sem %q (erro %v)", nome, trecho, err)
		}
	}
}

func TestProgramaExecutadoEApagado(t *testing.T) {
	t0 := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	res := &ArtefatosWindows{
		Execucoes: []Execucao{
			{Horario: t0, Fonte: "BAM", Caminho: `\Device\HarddiskVolume3\Users\Public\ferramenta.exe`, Arquivo: "registro/SYSTEM"},
			{Horario: t0, Fonte: "Prefetch", Caminho: `\VOLUME{01d9aa1b2c3d4e5f-1a2b3c4d}\USERS\PUBLIC\FERRAMENTA.EXE`, Arquivo: "x.pf"},
			{Horario: t0.Add(time.Hour), Fonte: "UserAssist", Caminho: `C:\Users\ana\Downloads\reinstalado.exe`},
			{Horario: t0, Fonte: "Amcache", Caminho: `c:\users\ana\so_existiu.exe`},
		},
		Mudancas: []MudancaArquivo{
			{Horario: t0.Add(5 * time.Minute), Tipo: "apagado", Caminho: `C:\Users\Public\ferramenta.exe`, Completo: true},
			{Horario: t0.Add(5 * time.Minute), Tipo: "apagado", Caminho: `C:\Users\ana\Downloads\reinstalado.exe`, Completo: true},
			{Horario: t0.Add(5 * time.Minute), Tipo: "apagado", Caminho: `C:\users\ana\so_existiu.exe`, Completo: true},
			{Horario: t0.Add(5 * time.Minute), Tipo: "criado", Caminho: `C:\Users\Public\outro.exe`, Completo: true},
		},
	}
	as := regrasUSN(res, "arquivos/C/$Extend/$UsnJrnl%3A$J")
	if len(as) != 1 || as[0].Regra != "win.usn.executado_apagado" || !strings.Contains(as[0].Titulo, "ferramenta.exe") ||
		!strings.Contains(as[0].Explicacao, "BAM, Prefetch") || as[0].Severidade != Media {
		t.Fatalf("achados inesperados: %+v", as)
	}
}
