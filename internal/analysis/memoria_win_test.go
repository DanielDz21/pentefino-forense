package analysis

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/memoria"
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
	// e a relação de módulos do kernel (sistema/modulos_kernel.csv)
	var mods bytes.Buffer
	mods.WriteString("ordem,base,bytes,nome,caminho\n")
	for _, l := range strings.Split(string(ref), "\n") {
		c := strings.Split(l, "|")
		switch c[0] {
		case "DRIVER":
			tam, _ := strconv.ParseUint(c[2], 16, 64)
			mods.WriteString(strings.Join([]string{"0", "0x" + c[1], strconv.FormatUint(tam, 10), c[3][strings.LastIndexAny(c[3], `\/`)+1:], c[3]}, ",") + "\n")
		case "RWX", "LIMPO":
			pids[c[0]] = c[1]
		case "PROC":
			csv.WriteString(c[1] + "," + c[2] + "," + c[3] + ",2026-12-14T17:55:00.0000000Z," + c[4] + ",,\n")
		}
	}
	arqs := map[string]string{arqRAMWin: string(img), "processos/processos.csv": csv.String(), arqModulosWin: mods.String()}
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
	if m == nil || m.Sistema != "windows" || m.Total != 44 || m.ForaDaLista != 0 || m.ForaDaColeta != 0 || m.ComRWX != 4 || !strings.Contains(m.Kernel, kernelMemWin) {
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
		remendarImagem(t, arqs, amostraMemWin, "tirar_da_lista.json")
	})
	r, err := Analisar(col, Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	oc := achadosDe(r, "win.memoria.processo_oculto")
	if len(oc) != 1 || oc[0].Severidade != Alta || !strings.Contains(oc[0].Titulo, "PING.EXE (PID ") || !strings.Contains(oc[0].Evidencias[0].Trecho, "-n 100001 127.0.0.1") {
		t.Fatalf("processo tirado da lista: %+v (avisos %v)", oc, r.Avisos)
	}
	if r.Memoria.ForaDaLista != 1 || r.Memoria.Total != 43 {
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
	// o recorte tem também restos de outro kernel, sem perfil: os dois são citados
	if r.Memoria != nil || !temAviso(r, "faltam os símbolos do kernel desta máquina (identificação ") || !temAviso(r, outro) || !temAviso(r, "pentefino simbolos") {
		t.Errorf("kernel sem perfil: esperava o aviso; avisos: %v", r.Avisos)
	}
	// com o perfil daquele kernel na pasta da equipe, a leitura acontece
	pasta := t.TempDir()
	emb, _ := os.ReadFile(filepath.Join("..", "artefatos", "memoria", "perfis", kernelMemWin+".json"))
	os.WriteFile(filepath.Join(pasta, outro+".json"), bytes.ReplaceAll(emb, []byte(kernelMemWin), []byte(outro)), 0o644)
	if r, err = Analisar(col, Opcoes{SemSigma: true, Simbolos: pasta}, "teste"); err != nil || r.Memoria == nil || r.Memoria.Total != 44 {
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
	if ks, err := KernelsDaMemoria(col); err != nil || !slices.Contains(ks, outro) {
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
		{"windows_10_19045", "68A17FAF3012B7846079AEECDBE0A5831", 95, 7},
		{"windows_11_26100", "953A8DE880B0818C32DA2DEC1D79C2D91", 129, 5},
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

// Processo pego no meio da criação ou do encerramento está fora da lista do
// kernel sem ter sido escondido. Visto numa máquina limpa de laboratório em
// 16/12/2026: MicrosoftEdgeUpdate com 7 threads, uma região e sem linha de
// comando, criado no mesmo segundo da captura.
func TestProcessoIncompletoNaoEEscondido(t *testing.T) {
	var p memoria.ProcessoWindows
	p.Nome, p.Threads = "MicrosoftEdgeU", 7
	p.Regioes = make([]memoria.RegiaoWindows, 1)
	if processoInteiro(p) {
		t.Error("processo com uma região só não é processo montado")
	}
	p.Regioes = make([]memoria.RegiaoWindows, 40)
	if !processoInteiro(p) {
		t.Error("processo com as regiões de um programa em execução tem de contar")
	}
}

// remendarImagem aplica na imagem de teste as trocas de 8 bytes de um arquivo
// de remendos de testdata/ (o que um rootkit faria na memória).
func remendarImagem(t *testing.T, arqs map[string]string, amostra, arquivo string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "artefatos", "memoria", "testdata", amostra, arquivo))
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
}

var amostrasMemWin = []string{"windows_2022_20348", "windows_10_19045", "windows_11_26100"}

// A leitura mais funda no Windows: os módulos do kernel batem com a relação da
// coleta, nenhum escondido, e o conteúdo da região injetada vai para a análise.
func TestMemoriaWindowsFunda(t *testing.T) {
	for _, amostra := range amostrasMemWin {
		r, err := Analisar(coletaComMemoriaWinDe(t, amostra, nil), Opcoes{SemSigma: true}, "teste")
		if err != nil {
			t.Fatal(err)
		}
		m := r.Memoria
		if m == nil || m.TotalModulos < 100 || m.ModulosEscondidos != 0 || m.ModulosForaDaColeta != 0 {
			t.Fatalf("%s: resumo: %+v avisos=%v", amostra, m, r.Avisos)
		}
		for _, a := range r.Achados {
			if strings.HasPrefix(a.Regra, "win.memoria.") && a.Severidade >= Alta {
				t.Errorf("%s: máquina limpa com alerta alto da memória: %s", amostra, a.Titulo)
			}
		}
		var injetada *RegiaoExtraida
		for i, reg := range m.Regioes {
			if reg.Processo == "PING.EXE" && reg.Bytes == 8192 && bytes.Contains(reg.Conteudo, []byte("PENTEFINO-LAB-MEMORIA-INJETADA")) {
				injetada = &m.Regioes[i]
			}
			if reg.Processo == "powershell.exe" || reg.Processo == "MsMpEng.exe" {
				t.Errorf("%s: região de programa que gera código foi extraída: %s", amostra, reg.Descricao)
			}
		}
		if injetada == nil || injetada.Paginas != 2 || injetada.Regra != "win.memoria.regiao_rwx_privada" || injetada.Cortada {
			t.Fatalf("%s: região injetada não extraída: %+v", amostra, m.Regioes)
		}
		saida := t.TempDir()
		if _, err := r.Gravar(saida, ""); err != nil {
			t.Fatal(err)
		}
		mods, _ := os.ReadFile(filepath.Join(saida, "memoria_modulos.csv"))
		bin, _ := os.ReadFile(filepath.Join(saida, filepath.FromSlash(injetada.Arquivo)))
		if !strings.Contains(string(mods), `ntoskrnl.exe,\SystemRoot\system32\ntoskrnl.exe,0xfffff`) || !strings.Contains(string(mods), ",true,true,false,false\n") || len(bin) != 8192 || bin[0] != 0x90 {
			t.Errorf("%s: memoria_modulos.csv ou região gravada (%d bytes):\n%.600s", amostra, len(bin), mods)
		}
		var html bytes.Buffer
		if err := r.HTML(&html); err != nil || !strings.Contains(html.String(), fmt.Sprintf("Módulos do kernel</span>%d (0 escondido(s))", m.TotalModulos)) || !strings.Contains(html.String(), "memoria_regioes") {
			t.Errorf("%s: relatório sem os módulos do kernel (%v)", amostra, err)
		}
	}
}

// Módulo tirado da lista do kernel (tirar_modulo.json) e módulo que a relação
// da coleta não mostrou.
func TestMemoriaWindowsModuloEscondido(t *testing.T) {
	for _, amostra := range amostrasMemWin {
		r, err := Analisar(coletaComMemoriaWinDe(t, amostra, func(arqs, _ map[string]string) { remendarImagem(t, arqs, amostra, "tirar_modulo.json") }), Opcoes{SemSigma: true}, "teste")
		if err != nil {
			t.Fatal(err)
		}
		esc := achadosDe(r, "win.memoria.modulo_escondido")
		if len(esc) != 1 || esc[0].Severidade != Critica || !strings.Contains(strings.ToLower(esc[0].Titulo), "escondido: null.sys") || !strings.Contains(strings.ToLower(esc[0].Evidencias[0].Trecho), `\drivers\null.sys`) || r.Memoria.ModulosEscondidos != 1 {
			t.Errorf("%s: módulo tirado da lista: %+v (avisos %v)", amostra, esc, r.Avisos)
		}
		if as := achadosDe(r, "win.memoria.modulo_fora_da_listagem"); len(as) != 0 {
			t.Errorf("%s: módulo escondido não é módulo fora da listagem: %+v", amostra, as)
		}
		saida := t.TempDir()
		r.Gravar(saida, "")
		if mods, _ := os.ReadFile(filepath.Join(saida, "memoria_modulos.csv")); !strings.Contains(string(mods), ",false,true,true,false\n") {
			t.Errorf("%s: memoria_modulos.csv sem o módulo escondido", amostra)
		}
	}
	semNull := func(arqs, _ map[string]string) {
		var out []string
		for _, l := range strings.Split(arqs[arqModulosWin], "\n") {
			if !strings.Contains(strings.ToLower(l), "null.sys") {
				out = append(out, l)
			}
		}
		arqs[arqModulosWin] = strings.Join(out, "\n")
	}
	r, err := Analisar(coletaComMemoriaWin(t, semNull), Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	as := achadosDe(r, "win.memoria.modulo_fora_da_listagem")
	if len(as) != 1 || as[0].Severidade != Alta || !strings.Contains(strings.ToLower(as[0].Titulo), "null.sys") || r.Memoria.ModulosForaDaColeta != 1 || len(achadosDe(r, "win.memoria.modulo_escondido")) != 0 {
		t.Errorf("módulo fora da relação da coleta: %+v (avisos %v)", as, r.Avisos)
	}
	// coleta sem a relação (pacote antigo): sem comparação, sem achado
	r, _ = Analisar(coletaComMemoriaWin(t, func(arqs, _ map[string]string) { delete(arqs, arqModulosWin) }), Opcoes{SemSigma: true}, "teste")
	if as := achadosDe(r, "win.memoria.modulo_fora_da_listagem"); len(as) != 0 || r.Memoria.TotalModulos < 100 {
		t.Errorf("sem relação para comparar: %+v", as)
	}
}

// O YARA examina as regiões dos processos do Windows e diz em qual casou.
func TestYaraNaMemoriaWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("o yara de mentira é um roteiro de shell")
	}
	bin := t.TempDir()
	roteiro := "#!/bin/sh\nfor a; do d=$a; done\ngrep -rl PENTEFINO-LAB-MEMORIA-INJETADA \"$d\" | while read f; do echo \"Regra_Lab $f\"; echo '0x40:$a: PENTEFINO-LAB-MEMORIA-INJETADA'; done\n"
	if err := os.WriteFile(filepath.Join(bin, "yara"), []byte(roteiro), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	regras := filepath.Join(t.TempDir(), "regras.yar")
	os.WriteFile(regras, []byte("rule Regra_Lab { strings: $a = \"PENTEFINO-LAB-MEMORIA-INJETADA\" condition: $a }\n"), 0o644)
	r, err := Analisar(coletaComMemoriaWinDe(t, "windows_11_26100", nil), Opcoes{SemSigma: true, YARA: regras}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	achou := false
	for _, a := range achadosDe(r, "yara.memoria") {
		achou = achou || (a.Severidade == Alta && strings.Contains(a.Titulo, "Regra_Lab, processo PING.EXE (PID ") && strings.Contains(a.Titulo, "rwx (anônima)"))
	}
	if !achou {
		t.Errorf("YARA na memória do Windows: %+v (avisos %v)", achadosDe(r, "yara.memoria"), r.Avisos)
	}
}

// TestMontarColetaDoLabWindows monta, a partir da imagem inteira de
// lab/vm (tarefas/memoria.cmd, em PENTEFINO_MEMORIA_LAB_WIN), uma coleta como
// a que o coletor gravaria, na pasta PENTEFINO_MEMORIA_COLETA, para rodar o
// "pentefino analisar" de verdade em cima dela. Se a máquina fez também uma
// coleta de verdade (PENTEFINO_COLETA_DO_LAB, a pasta que ela gravou), a
// relação de módulos do kernel e a lista de processos vêm dela, e não da
// referência. Roteiro em lab/ROTEIRO.md.
func TestMontarColetaDoLabWindows(t *testing.T) {
	lab, destino, coleta := os.Getenv("PENTEFINO_MEMORIA_LAB_WIN"), os.Getenv("PENTEFINO_MEMORIA_COLETA"), os.Getenv("PENTEFINO_COLETA_DO_LAB")
	if lab == "" || destino == "" {
		t.Skip("PENTEFINO_MEMORIA_LAB_WIN e PENTEFINO_MEMORIA_COLETA não definidos")
	}
	ram, err := os.ReadFile(filepath.Join(lab, "ram.bruta"))
	if err != nil {
		t.Fatal(err)
	}
	ref, _ := os.ReadFile(filepath.Join(lab, "referencia.txt"))
	var procs, mods bytes.Buffer
	procs.WriteString("PID,PPID,Nome,Inicio,Caminho,SHA256,LinhaDeComando\n")
	mods.WriteString("ordem,base,bytes,nome,caminho\n")
	for _, l := range strings.Split(strings.ReplaceAll(string(ref), "\r", ""), "\n") {
		c := strings.Split(l, "|")
		switch c[0] {
		case "DRIVER":
			tam, _ := strconv.ParseUint(c[2], 16, 64)
			mods.WriteString(strings.Join([]string{"0", "0x" + c[1], strconv.FormatUint(tam, 10), c[3][strings.LastIndexAny(c[3], `\/`)+1:], c[3]}, ",") + "\n")
		case "PROC":
			procs.WriteString(c[1] + "," + c[2] + "," + c[3] + ",2026-12-16T12:00:00.0000000Z," + c[4] + ",,\n")
		}
	}
	arqs := map[string]string{arqRAMWin: string(ram), "processos/processos.csv": procs.String(), arqModulosWin: mods.String()}
	if coleta != "" {
		for _, rel := range []string{"processos/processos.csv", arqModulosWin} {
			b, err := os.ReadFile(filepath.Join(coleta, filepath.FromSlash(rel)))
			if err != nil {
				t.Fatal(err)
			}
			arqs[rel] = string(b)
		}
	}
	dir := coletaFalsaHost(t, "windows", "ALVO-MEMORIA", "lab-memoria-win", arqs)
	os.RemoveAll(destino)
	if err := os.Rename(dir, destino); err != nil {
		if err = os.CopyFS(destino, os.DirFS(dir)); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("coleta montada em %s", destino)
}

// O despejo para o YARA não grava de novo a região sem página nova (a mesma
// biblioteca em outro processo), grava a que tem uma página diferente e não
// gasta disco nem limite com página zerada.
func TestDespejoSemRepeticao(t *testing.T) {
	dir := t.TempDir()
	descr, vistos := map[string]string{}, map[[32]byte]bool{}
	dll := make([]byte, 3*4096)
	copy(dll, "cabecalho")
	copy(dll[2*4096:], "codigo")
	if n := gravarDespejo(dir, descr, vistos, 10, "a.exe", 0x1000, 0x4000, "r-x", `\Windows\x.dll`, dll); n != 2*4096 {
		t.Errorf("primeira vez: %d bytes de conteúdo, esperava duas páginas", n)
	}
	if n := gravarDespejo(dir, descr, vistos, 11, "b.exe", 0x1000, 0x4000, "r-x", `\Windows\x.dll`, dll); n != 0 || len(descr) != 1 {
		t.Errorf("região repetida foi gravada de novo: %d bytes, %d arquivos", n, len(descr))
	}
	alterada := append([]byte{}, dll...)
	copy(alterada[4096:], "injetado")
	if n := gravarDespejo(dir, descr, vistos, 12, "c.exe", 0x1000, 0x4000, "r-x", `\Windows\x.dll`, alterada); n != 3*4096 || len(descr) != 2 {
		t.Errorf("região com página alterada devia ser gravada inteira: %d bytes, %d arquivos", n, len(descr))
	}
	if n := gravarDespejo(dir, descr, vistos, 13, "d.exe", 0, 0x2000, "rw-", "", make([]byte, 8192)); n != 0 || len(descr) != 2 {
		t.Errorf("região só de zeros não devia ser gravada: %d", n)
	}
	for rel := range descr {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil || len(b) != 3*4096 || string(b[2*4096:2*4096+6]) != "codigo" {
			t.Errorf("%s: o arquivo tem de manter o tamanho e as posições da região (%d bytes, %v)", rel, len(b), err)
		}
	}
}
