package analysis

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// As regras da memória são provadas com o recorte de uma imagem de verdade
// (internal/artefatos/memoria/testdata): a máquina de laboratório tem um
// processo com memória anônima de escrita e execução e um com o executável
// apagado.
func coletaComMemoria(t *testing.T, amostra string, mexer func(arqs map[string]string, pids map[string]string)) string {
	t.Helper()
	dir := filepath.Join("..", "artefatos", "memoria", "testdata", amostra)
	gz := func(nome string) string {
		f, err := os.Open(filepath.Join(dir, nome))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		z, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(z)
		return string(b)
	}
	ks, _ := os.ReadFile(filepath.Join(dir, "kallsyms.txt"))
	ref, _ := os.ReadFile(filepath.Join(dir, "processos.txt"))
	// a lista que a coleta faria por /proc, a partir da referência da máquina
	var csv bytes.Buffer
	csv.WriteString(procHdr)
	pids := map[string]string{} // linha de comando ou nome -> pid
	for _, l := range strings.Split(strings.TrimSpace(string(ref)), "\n") {
		c := strings.Split(l, "|") // pid|ppid|comm|exe|uid
		if len(c) != 5 || c[2] == "" {
			continue
		}
		pids[c[2]] = c[0]
		csv.WriteString(strings.Join([]string{c[0], c[1], c[2], strings.TrimSpace(c[4]), "2027-01-10T03:00:00Z", c[3],
			map[bool]string{true: "true", false: "false"}[strings.HasSuffix(c[3], "(deleted)")], "", "", "/"}, ",") + "\n")
	}
	arqs := map[string]string{arqRAM: gz("ram.lime.gz"), arqBTF: gz("btf_vmlinux.gz"), arqKallsyms: string(ks), "processos/processos_proc.csv": csv.String()}
	if mexer != nil {
		mexer(arqs, pids)
	}
	return coletaFalsaHost(t, "linux", "alvo-memoria", "memoria", arqs)
}

func semLinhaDoPID(csv, pid string) string {
	var out []string
	for _, l := range strings.Split(csv, "\n") {
		if !strings.HasPrefix(l, pid+",") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

func TestMemoriaLinux(t *testing.T) {
	for _, amostra := range []string{"ubuntu_5.15", "ubuntu_7.0"} {
		r, err := Analisar(coletaComMemoria(t, amostra, nil), Opcoes{SemSigma: true}, "teste")
		if err != nil {
			t.Fatal(err)
		}
		m := r.Memoria
		if m == nil || m.Total < 50 || m.DoKernel < 40 || m.ComRWX != 1 || m.ForaDaLista != 0 || !strings.HasPrefix(m.Kernel, "Linux version ") {
			t.Fatalf("%s: resumo da memória: %+v avisos=%v", amostra, m, r.Avisos)
		}
		rwx := achadosDe(r, "lnx.memoria.regiao_rwx_anonima")
		if len(rwx) != 1 || rwx[0].Severidade != Media || !strings.Contains(rwx[0].Titulo, "alvo (PID ") || !strings.Contains(rwx[0].Evidencias[0].Trecho, "rwx (anônima, 8 KiB)") {
			t.Errorf("%s: região rwx: %+v", amostra, rwx)
		}
		// a listagem por /proc já mostrou o executável apagado: a memória não repete
		if as := append(achadosDe(r, "lnx.memoria.exe_apagado"), achadosDe(r, "lnx.memoria.processo_oculto")...); len(as) != 0 {
			t.Errorf("%s: achados que não deviam existir: %+v", amostra, as)
		}
		saida := t.TempDir()
		if _, err := r.Gravar(saida, ""); err != nil {
			t.Fatal(err)
		}
		csv, _ := os.ReadFile(filepath.Join(saida, "memoria_processos.csv"))
		if !strings.Contains(string(csv), ",/tmp/apagado,true,/tmp/apagado dormir,") || !strings.Contains(string(csv), ",kthreadd,true,") {
			t.Errorf("%s: memoria_processos.csv:\n%s", amostra, csv)
		}
		var html bytes.Buffer
		if err := r.HTML(&html); err != nil || !strings.Contains(html.String(), `id="memoria"`) || !strings.Contains(html.String(), "Memória RAM (experimental)") {
			t.Errorf("%s: relatório sem a seção de memória (%v)", amostra, err)
		}
	}
}

func TestMemoriaProcessoEscondidoEExeApagado(t *testing.T) {
	antes := idadeMinimaOcultoNs
	idadeMinimaOcultoNs = 0 // a máquina de laboratório tem segundos de vida
	defer func() { idadeMinimaOcultoNs = antes }()
	var pidEscondido string
	col := coletaComMemoria(t, "ubuntu_6.8", func(arqs, pids map[string]string) {
		pidEscondido = pids["apagado"]
		// a listagem "não viu" o processo /tmp/apagado...
		arqs["processos/processos_proc.csv"] = semLinhaDoPID(arqs["processos/processos_proc.csv"], pidEscondido)
	})
	r, err := Analisar(col, Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	oc := achadosDe(r, "lnx.memoria.processo_oculto")
	if len(oc) != 1 || oc[0].Severidade != Alta || !strings.Contains(oc[0].Titulo, "apagado (PID "+pidEscondido+")") || !strings.Contains(oc[0].Evidencias[0].Trecho, "/tmp/apagado dormir") {
		t.Errorf("processo escondido: %+v (avisos %v)", oc, r.Avisos)
	}
	// ...e, noutro caso, viu o processo mas não que o executável foi apagado
	col = coletaComMemoria(t, "ubuntu_6.8", func(arqs, pids map[string]string) {
		arqs["processos/processos_proc.csv"] = strings.ReplaceAll(strings.ReplaceAll(arqs["processos/processos_proc.csv"], "/tmp/apagado (deleted),true", "/tmp/apagado,false"), "(deleted)", "")
	})
	if r, err = Analisar(col, Opcoes{SemSigma: true}, "teste"); err != nil {
		t.Fatal(err)
	}
	if ap := achadosDe(r, "lnx.memoria.exe_apagado"); len(ap) != 1 || ap[0].Severidade != Alta || !strings.Contains(ap[0].Titulo, "apagado (PID ") {
		t.Errorf("executável apagado só na memória: %+v", ap)
	}
	if oc := achadosDe(r, "lnx.memoria.processo_oculto"); len(oc) != 0 {
		t.Errorf("com a lista completa não há processo escondido: %+v", oc)
	}
}

// Com o limite de idade de verdade (10 minutos), um processo novo que falta
// na listagem não é escondido: nasceu durante a coleta.
func TestMemoriaProcessoNovoNaoEEscondido(t *testing.T) {
	col := coletaComMemoria(t, "ubuntu_6.8", func(arqs, pids map[string]string) {
		arqs["processos/processos_proc.csv"] = semLinhaDoPID(arqs["processos/processos_proc.csv"], pids["apagado"])
	})
	r, err := Analisar(col, Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	if oc := achadosDe(r, "lnx.memoria.processo_oculto"); len(oc) != 0 || r.Memoria.ForaDaLista != 0 {
		t.Errorf("processo de segundos de vida não é escondido: %+v", oc)
	}
}

// Memória que não pôde ser lida vira aviso, nunca silêncio.
func TestMemoriaNaoAnalisada(t *testing.T) {
	casos := map[string]func(arqs, pids map[string]string){
		"não guardou os tipos":  func(arqs, _ map[string]string) { delete(arqs, arqBTF) },
		"zerados":               func(arqs, _ map[string]string) { arqs[arqKallsyms] = "0000000000000000 D init_task\n" },
		"não é uma imagem LiME": func(arqs, _ map[string]string) { arqs[arqRAM] = strings.Repeat("lixo", 4096) },
		"não localizado": func(arqs, _ map[string]string) {
			arqs[arqKallsyms] = strings.ReplaceAll(arqs[arqKallsyms], " D linux_banner", " D linux_banner_antigo") + "ffffffff81e00100 D linux_banner\n"
		},
	}
	for motivo, mexer := range casos {
		r, err := Analisar(coletaComMemoria(t, "ubuntu_6.8", mexer), Opcoes{SemSigma: true}, "teste")
		if err != nil {
			t.Fatal(err)
		}
		achou := false
		for _, a := range r.Avisos {
			if strings.Contains(a, "NÃO analisada") && strings.Contains(a, motivo) {
				achou = true
			}
		}
		if !achou || r.Memoria != nil {
			t.Errorf("%q: esperava o aviso de memória não analisada; avisos: %v", motivo, r.Avisos)
		}
	}
	// coleta sem captura de memória: nem aviso, nem seção
	r, _ := Analisar(coletaFalsaHost(t, "linux", "sem-ram", "x", map[string]string{"processos/processos_proc.csv": procHdr}), Opcoes{SemSigma: true}, "teste")
	for _, a := range r.Avisos {
		if strings.Contains(a, "Memória") {
			t.Errorf("coleta sem memória não devia ter aviso: %s", a)
		}
	}
}
