package analysis

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	amostraMemWin = "windows_2022_20348"
	kernelMemWin  = "D801A9AFC0FB7761380800F708633DEA1"
)

// As regras da memória do Windows são provadas com o recorte de uma imagem de
// verdade (internal/artefatos/memoria/testdata): a máquina de laboratório tem
// um processo que recebeu de outro uma região privada de escrita e execução.
func coletaComMemoriaWin(t *testing.T, mexer func(arqs map[string]string, pids map[string]string)) string {
	t.Helper()
	return coletaComMemoriaWinDe(t, amostraMemWin, mexer)
}

func coletaComMemoriaWinDe(t *testing.T, amostra string, mexer func(arqs map[string]string, pids map[string]string)) string {
	t.Helper()
	dir := filepath.Join("..", "artefatos", "memoria", "testdata", amostra)
	f, err := os.Open(filepath.Join(dir, "ram.lime.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	img, _ := io.ReadAll(z)
	ref, _ := os.ReadFile(filepath.Join(dir, "referencia.txt"))
	// a lista que a coleta faria (processos/processos.csv), a partir do que o Windows informou
	var csv bytes.Buffer
	csv.WriteString("PID,PPID,Nome,Inicio,Caminho,SHA256,LinhaDeComando\n")
	pids := map[string]string{} // marcador do laboratório -> pid
	for _, l := range strings.Split(string(ref), "\n") {
		c := strings.Split(l, "|")
		switch c[0] {
		case "RWX", "LIMPO":
			pids[c[0]] = c[1]
		case "PROC":
			csv.WriteString(c[1] + "," + c[2] + "," + c[3] + ",2026-12-14T17:55:00.0000000Z," + c[4] + ",,\n")
		}
	}
	arqs := map[string]string{arqRAMWin: string(img), "processos/processos.csv": csv.String()}
	if mexer != nil {
		mexer(arqs, pids)
	}
	return coletaFalsaHost(t, "windows", "ALVO-MEMORIA", "memoria", arqs)
}

func TestMemoriaWindows(t *testing.T) {
	r, err := Analisar(coletaComMemoriaWin(t, nil), Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	m := r.Memoria
	if m == nil || m.Sistema != "windows" || m.Total != 45 || m.ForaDaLista != 0 || m.ForaDaColeta != 0 || m.Encerrados == 0 || m.ComRWX != 3 || !strings.Contains(m.Kernel, kernelMemWin) {
		t.Fatalf("resumo da memória: %+v avisos=%v", m, r.Avisos)
	}
	sev := map[string]Severidade{}
	for _, a := range achadosDe(r, "win.memoria.regiao_rwx_privada") {
		sev[strings.SplitN(strings.TrimPrefix(a.Titulo, "Memória privada com escrita e execução em "), " ", 2)[0]] = a.Severidade
		if strings.Contains(a.Titulo, "PING.EXE") && !strings.Contains(a.Evidencias[0].Trecho, "rwx (privada, 8 KiB)") {
			t.Errorf("evidência da região injetada: %+v", a.Evidencias)
		}
	}
	// o processo que recebeu a região é médio; o PowerShell (.NET) e o antivírus são baixos
	if len(sev) != 3 || sev["PING.EXE"] != Media || sev["powershell.exe"] != Baixa || sev["MsMpEng.exe"] != Baixa {
		t.Errorf("achados de região rwx: %v", sev)
	}
	for _, a := range r.Achados {
		if strings.HasPrefix(a.Regra, "win.memoria.") && a.Severidade >= Alta {
			t.Errorf("máquina de laboratório sem processo escondido não pode ter alerta alto da memória: %s", a.Titulo)
		}
	}
	saida := t.TempDir()
	if _, err := r.Gravar(saida, ""); err != nil {
		t.Fatal(err)
	}
	csv, _ := os.ReadFile(filepath.Join(saida, "memoria_processos.csv"))
	if !strings.Contains(string(csv), `,PING.EXE,`) || !strings.Contains(string(csv), `\Windows\System32\PING.EXE,"""C:\Windows\System32\ping.exe"" -n 100000 127.0.0.1",`) ||
		!strings.Contains(string(csv), "\n4,0,System,2026-12-1") {
		t.Errorf("memoria_processos.csv:\n%s", csv)
	}
	var html bytes.Buffer
	if err := r.HTML(&html); err != nil || !strings.Contains(html.String(), `id="memoria"`) || !strings.Contains(html.String(), "Ativos fora da lista do kernel") {
		t.Errorf("relatório sem a seção de memória do Windows (%v)", err)
	}
}

// Processo tirado da lista do kernel: os dois remendos de tirar_da_lista.json
// fazem na imagem o que um rootkit faz na memória.
func TestMemoriaWindowsProcessoOculto(t *testing.T) {
	col := coletaComMemoriaWin(t, func(arqs, pids map[string]string) {
		b, err := os.ReadFile(filepath.Join("..", "artefatos", "memoria", "testdata", amostraMemWin, "tirar_da_lista.json"))
		if err != nil {
			t.Fatal(err)
		}
		var remendos []struct {
			Posicao int64  `json:"posicao"`
			Valor   uint64 `json:"valor"`
		}
		if err := json.Unmarshal(b, &remendos); err != nil || len(remendos) != 2 {
			t.Fatalf("remendos: %v", err)
		}
		img := []byte(arqs[arqRAMWin])
		for _, r := range remendos {
			for i := 0; i < 8; i++ {
				img[r.Posicao+int64(i)] = byte(r.Valor >> (8 * i))
			}
		}
		arqs[arqRAMWin] = string(img)
	})
	r, err := Analisar(col, Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	oc := achadosDe(r, "win.memoria.processo_oculto")
	if len(oc) != 1 || oc[0].Severidade != Alta || !strings.Contains(oc[0].Titulo, "PING.EXE (PID ") || !strings.Contains(oc[0].Evidencias[0].Trecho, "-n 100001 127.0.0.1") {
		t.Fatalf("processo tirado da lista: %+v (avisos %v)", oc, r.Avisos)
	}
	if r.Memoria.ForaDaLista != 1 || r.Memoria.Total != 44 {
		t.Errorf("resumo: %+v", r.Memoria)
	}
}

func TestMemoriaWindowsForaDaListagem(t *testing.T) {
	semPID := func(arqs, pids map[string]string) {
		var out []string
		for _, l := range strings.Split(arqs["processos/processos.csv"], "\n") {
			if !strings.HasPrefix(l, pids["LIMPO"]+",") {
				out = append(out, l)
			}
		}
		arqs["processos/processos.csv"] = strings.Join(out, "\n")
	}
	// com o limite de verdade (10 minutos), o processo novo que falta na listagem não conta
	r, err := Analisar(coletaComMemoriaWin(t, semPID), Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	if as := achadosDe(r, "win.memoria.processo_fora_da_listagem"); len(as) != 0 || r.Memoria.ForaDaColeta != 0 {
		t.Errorf("processo de segundos de vida não é escondido: %+v", as)
	}
	antes := idadeMinimaOcultoWin
	idadeMinimaOcultoWin = -time.Hour // a máquina de laboratório tem minutos de vida
	defer func() { idadeMinimaOcultoWin = antes }()
	if r, err = Analisar(coletaComMemoriaWin(t, semPID), Opcoes{SemSigma: true}, "teste"); err != nil {
		t.Fatal(err)
	}
	as := achadosDe(r, "win.memoria.processo_fora_da_listagem")
	if len(as) != 1 || as[0].Severidade != Alta || !strings.Contains(as[0].Titulo, "PING.EXE (PID ") {
		t.Errorf("processo fora da listagem: %+v (avisos %v)", as, r.Avisos)
	}
}

// Sem perfil para o kernel, ou com imagem que não dá para ler, a análise
// avisa; com o perfil na pasta da equipe, lê.
func TestMemoriaWindowsNaoAnalisada(t *testing.T) {
	// a identificação do kernel é trocada na imagem: vira um kernel que o binário não conhece
	guid := []byte{0xAF, 0xA9, 0x01, 0xD8, 0xFB, 0xC0, 0x61, 0x77}
	outroKernel := func(arqs, _ map[string]string) {
		img := []byte(arqs[arqRAMWin])
		if bytes.Count(img, guid) == 0 {
			t.Fatal("identificação do kernel não encontrada no recorte")
		}
		arqs[arqRAMWin] = string(bytes.ReplaceAll(img, guid, []byte{0xAF, 0xA9, 0x01, 0xD9, 0xFB, 0xC0, 0x61, 0x77}))
	}
	temAviso := func(r *Resultado, trecho string) bool {
		for _, a := range r.Avisos {
			if strings.Contains(a, "NÃO analisada") && strings.Contains(a, trecho) {
				return true
			}
		}
		return false
	}
	col := coletaComMemoriaWin(t, outroKernel)
	r, err := Analisar(col, Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	outro := "D901A9AFC0FB7761380800F708633DEA1"
	if r.Memoria != nil || !temAviso(r, "faltam os símbolos do kernel desta máquina (identificação "+outro+")") || !temAviso(r, "pentefino simbolos") {
		t.Errorf("kernel sem perfil: esperava o aviso; avisos: %v", r.Avisos)
	}
	// com o perfil daquele kernel na pasta da equipe, a leitura acontece
	pasta := t.TempDir()
	emb, _ := os.ReadFile(filepath.Join("..", "artefatos", "memoria", "perfis", kernelMemWin+".json"))
	os.WriteFile(filepath.Join(pasta, outro+".json"), bytes.ReplaceAll(emb, []byte(kernelMemWin), []byte(outro)), 0o644)
	if r, err = Analisar(col, Opcoes{SemSigma: true, Simbolos: pasta}, "teste"); err != nil || r.Memoria == nil || r.Memoria.Total != 45 {
		t.Errorf("com o perfil na pasta de símbolos: %+v %v %v", r.Memoria, r.Avisos, err)
	}
	// perfil de outro kernel com o nome deste é recusado
	os.WriteFile(filepath.Join(pasta, outro+".json"), emb, 0o644)
	if r, _ = Analisar(col, Opcoes{SemSigma: true, Simbolos: pasta}, "teste"); r.Memoria != nil || !temAviso(r, "faltam os símbolos") {
		t.Errorf("perfil trocado devia ser recusado: %v", r.Avisos)
	}
	r, _ = Analisar(coletaComMemoriaWin(t, func(arqs, _ map[string]string) { arqs[arqRAMWin] = strings.Repeat("lixo", 1<<16) }), Opcoes{SemSigma: true}, "teste")
	if r.Memoria != nil || !temAviso(r, "identificação do kernel do Windows não foi encontrada") {
		t.Errorf("imagem ilegível: %v", r.Avisos)
	}
	// coleta sem captura de memória: nem aviso, nem seção
	r, _ = Analisar(coletaFalsaHost(t, "windows", "SEM-RAM", "x", map[string]string{"processos/processos.csv": "PID,PPID,Nome\n4,0,System\n"}), Opcoes{SemSigma: true}, "teste")
	for _, a := range r.Avisos {
		if strings.Contains(a, "Memória") {
			t.Errorf("coleta sem memória não devia ter aviso: %s", a)
		}
	}
	if ks, err := KernelsDaMemoria(col); err != nil || len(ks) == 0 || ks[0] != outro {
		t.Errorf("KernelsDaMemoria: %v %v", ks, err)
	}
}

// O Windows 10 e o 11 com área de trabalho têm mais programas que geram código
// (navegador, busca, .NET): só o processo que recebeu a região de outro pode
// passar de baixa, e nada pode aparecer como escondido.
func TestMemoriaWindowsCliente(t *testing.T) {
	for _, c := range []struct {
		amostra, kernel string
		total, comRWX   int
	}{
		{"windows_10_19045", "68A17FAF3012B7846079AEECDBE0A5831", 76, 5},
		{"windows_11_26100", "953A8DE880B0818C32DA2DEC1D79C2D91", 130, 4},
	} {
		t.Run(c.amostra, func(t *testing.T) {
			r, err := Analisar(coletaComMemoriaWinDe(t, c.amostra, nil), Opcoes{SemSigma: true}, "teste")
			if err != nil {
				t.Fatal(err)
			}
			m := r.Memoria
			if m == nil || m.Sistema != "windows" || m.Total != c.total || m.ForaDaLista != 0 || m.ForaDaColeta != 0 || m.ComRWX != c.comRWX || !strings.Contains(m.Kernel, c.kernel) {
				t.Fatalf("resumo da memória: total %d, fora da lista %d, fora da coleta %d, com rwx %d, avisos=%v", m.Total, m.ForaDaLista, m.ForaDaColeta, m.ComRWX, r.Avisos)
			}
			ping := 0
			for _, a := range achadosDe(r, "win.memoria.regiao_rwx_privada") {
				t.Logf("%s: %s", a.Severidade, a.Titulo)
				if strings.Contains(a.Titulo, "PING.EXE") {
					ping++
					if a.Severidade != Media {
						t.Errorf("processo injetado: %s", a.Severidade)
					}
				} else if a.Severidade != Baixa {
					t.Errorf("falso positivo acima de baixa: %s (%s)", a.Titulo, a.Severidade)
				}
			}
			if ping != 1 {
				t.Errorf("esperava um achado no processo injetado, veio %d", ping)
			}
			for _, id := range []string{"win.memoria.processo_oculto", "win.memoria.processo_fora_da_listagem"} {
				for _, a := range achadosDe(r, id) {
					t.Errorf("achado indevido na máquina limpa: %s", a.Titulo)
				}
			}
		})
	}
}
