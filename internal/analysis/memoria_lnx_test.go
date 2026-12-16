package analysis

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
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
	// /proc/modules e /proc/net/tcp como a coleta os guardaria
	mods, _ := os.ReadFile(filepath.Join(dir, "modulos.txt"))
	tcp, _ := os.ReadFile(filepath.Join(dir, "proc_net_tcp.txt"))
	var con bytes.Buffer
	con.WriteString("protocolo,endereco_local,porta_local,endereco_remoto,porta_remota,estado,uid,inode,pid,processo\n")
	for _, l := range strings.Split(strings.TrimSpace(string(tcp)), "\n")[1:] {
		c := strings.Fields(l)
		if len(c) < 10 {
			continue
		}
		porta := func(s string) string {
			n, _ := strconv.ParseUint(s[strings.IndexByte(s, ':')+1:], 16, 16)
			return strconv.FormatUint(n, 10)
		}
		con.WriteString(strings.Join([]string{"tcp", "127.0.0.1", porta(c[1]), "127.0.0.1", porta(c[2]), map[string]string{"0A": "LISTEN", "01": "ESTABLISHED"}[c[3]], "0", c[9], "", ""}, ",") + "\n")
	}
	arqs := map[string]string{arqRAM: gz("ram.lime.gz"), arqBTF: gz("btf_vmlinux.gz"), arqKallsyms: string(ks), "processos/processos_proc.csv": csv.String(),
		"sistema/modules.txt": string(mods), "rede/conexoes_proc.csv": con.String()}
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

// A leitura mais funda: módulo do kernel que se tirou da lista, soquetes, e o
// conteúdo da região injetada copiado para a análise. A máquina de laboratório
// carrega o módulo pentefino_lab_oculto (escondido) e o pentefino_lab_visivel.
func TestMemoriaFunda(t *testing.T) {
	for _, amostra := range []string{"ubuntu_5.15", "ubuntu_6.8", "ubuntu_6.8_5niveis", "ubuntu_7.0"} {
		r, err := Analisar(coletaComMemoria(t, amostra, nil), Opcoes{SemSigma: true}, "teste")
		if err != nil {
			t.Fatal(err)
		}
		m := r.Memoria
		if m == nil || m.TotalModulos != 3 || m.ModulosEscondidos != 1 || m.ModulosForaDaColeta != 0 || m.TotalSoquetes != 4 || m.EscutasForaDaColeta != 0 || m.SoquetesBrutos != 0 {
			t.Fatalf("%s: resumo: %+v avisos=%v", amostra, m, r.Avisos)
		}
		esc := achadosDe(r, "lnx.memoria.modulo_escondido")
		if len(esc) != 1 || esc[0].Severidade != Critica || !strings.Contains(esc[0].Titulo, "pentefino_lab_oculto") || !strings.Contains(esc[0].Evidencias[0].Trecho, "fora da árvore do kernel: true") {
			t.Errorf("%s: módulo escondido: %+v", amostra, esc)
		}
		for _, regra := range []string{"lnx.memoria.modulo_fora_da_listagem", "lnx.memoria.escuta_oculta", "lnx.memoria.soquete_bruto"} {
			if as := achadosDe(r, regra); len(as) != 0 {
				t.Errorf("%s: %s não devia disparar: %+v", amostra, regra, as)
			}
		}
		if len(m.Regioes) != 1 || m.Regioes[0].Bytes != 8192 || m.Regioes[0].Paginas != 2 || !bytes.Contains(m.Regioes[0].Conteudo, []byte("PENTEFINO-LAB-MEMORIA-INJETADA")) {
			t.Fatalf("%s: região extraída: %+v", amostra, m.Regioes)
		}
		saida := t.TempDir()
		if _, err := r.Gravar(saida, ""); err != nil {
			t.Fatal(err)
		}
		mods, _ := os.ReadFile(filepath.Join(saida, "memoria_modulos.csv"))
		soq, _ := os.ReadFile(filepath.Join(saida, "memoria_soquetes.csv"))
		reg, _ := os.ReadFile(filepath.Join(saida, "memoria_regioes.csv"))
		bin, _ := os.ReadFile(filepath.Join(saida, filepath.FromSlash(m.Regioes[0].Arquivo)))
		if !strings.Contains(string(mods), "pentefino_lab_oculto,") || !strings.Contains(string(mods), ",false,true,true\n") || !strings.Contains(string(mods), "dummy,") {
			t.Errorf("%s: memoria_modulos.csv:\n%s", amostra, mods)
		}
		if !strings.Contains(string(soq), ",alvo,3,inet,tcp,escuta,127.0.0.1,4444,,0,") || !strings.Contains(string(soq), ",inet,udp,,0.0.0.0,5353,") || !strings.Contains(string(soq), ",estabelecida,127.0.0.1,4444,127.0.0.1,") {
			t.Errorf("%s: memoria_soquetes.csv:\n%s", amostra, soq)
		}
		if !strings.Contains(string(reg), m.Regioes[0].SHA256) || len(bin) != 8192 || bin[0] != 0x90 {
			t.Errorf("%s: região gravada: %d bytes; csv:\n%s", amostra, len(bin), reg)
		}
		var html bytes.Buffer
		if err := r.HTML(&html); err != nil || !strings.Contains(html.String(), "Módulos do kernel</span>3 (1 escondido(s))") || !strings.Contains(html.String(), "memoria_regioes") {
			t.Errorf("%s: relatório sem os números novos (%v)", amostra, err)
		}
	}
}

// Módulo e porta que a memória mostra e a listagem da coleta não.
func TestMemoriaForaDaListagem(t *testing.T) {
	semLinha := func(texto, trecho string) string {
		var out []string
		for _, l := range strings.Split(texto, "\n") {
			if !strings.Contains(l, trecho) {
				out = append(out, l)
			}
		}
		return strings.Join(out, "\n")
	}
	mexer := func(arqs, _ map[string]string) {
		arqs["sistema/modules.txt"] = semLinha(arqs["sistema/modules.txt"], "pentefino_lab_visivel")
		arqs["rede/conexoes_proc.csv"] = semLinha(arqs["rede/conexoes_proc.csv"], ",4444,127.0.0.1,0,LISTEN")
	}
	// A porta 4444 continua na listagem pela conexão estabelecida: só some de
	// vez tirando também essa linha.
	mexerTudo := func(arqs, pids map[string]string) {
		mexer(arqs, pids)
		arqs["rede/conexoes_proc.csv"] = semLinha(arqs["rede/conexoes_proc.csv"], "tcp,127.0.0.1,4444,")
	}
	r, err := Analisar(coletaComMemoria(t, "ubuntu_6.8", mexerTudo), Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	mod := achadosDe(r, "lnx.memoria.modulo_fora_da_listagem")
	if len(mod) != 1 || mod[0].Severidade != Alta || !strings.Contains(mod[0].Titulo, "pentefino_lab_visivel") {
		t.Errorf("módulo fora da listagem: %+v", mod)
	}
	// máquina de segundos de vida: com o limite de idade de verdade a porta não conta
	if as := achadosDe(r, "lnx.memoria.escuta_oculta"); len(as) != 0 || r.Memoria.EscutasForaDaColeta != 0 {
		t.Errorf("porta de processo novo não é escondida: %+v", as)
	}
	antes := idadeMinimaOcultoNs
	idadeMinimaOcultoNs = 0
	defer func() { idadeMinimaOcultoNs = antes }()
	if r, err = Analisar(coletaComMemoria(t, "ubuntu_6.8", mexerTudo), Opcoes{SemSigma: true}, "teste"); err != nil {
		t.Fatal(err)
	}
	esc := achadosDe(r, "lnx.memoria.escuta_oculta")
	if len(esc) != 1 || esc[0].Severidade != Alta || !strings.Contains(esc[0].Titulo, "4444/tcp, de alvo (PID ") || !strings.Contains(esc[0].Evidencias[0].Trecho, "/bin/alvo escuta") {
		t.Errorf("porta em escuta fora da listagem: %+v", esc)
	}
	// coleta sem as duas listagens: sem comparação, sem achado
	r, _ = Analisar(coletaComMemoria(t, "ubuntu_6.8", func(arqs, _ map[string]string) {
		delete(arqs, "sistema/modules.txt")
		delete(arqs, "rede/conexoes_proc.csv")
	}), Opcoes{SemSigma: true}, "teste")
	if as := append(achadosDe(r, "lnx.memoria.modulo_fora_da_listagem"), achadosDe(r, "lnx.memoria.escuta_oculta")...); len(as) != 0 || len(achadosDe(r, "lnx.memoria.modulo_escondido")) != 1 {
		t.Errorf("sem listagem para comparar: %+v", as)
	}
}

// O YARA examina as regiões dos processos e diz em qual a regra casou. O
// binário de verdade é exercitado no laboratório; aqui entra um de mentira,
// que casa um texto fixo, para provar o caminho inteiro.
func TestYaraNaMemoria(t *testing.T) {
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
	r, err := Analisar(coletaComMemoria(t, "ubuntu_7.0", nil), Opcoes{SemSigma: true, YARA: regras}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	ys := achadosDe(r, "yara.memoria")
	if len(ys) != 1 || ys[0].Severidade != Alta || !strings.Contains(ys[0].Titulo, "Regra_Lab, processo alvo (PID ") || !strings.Contains(ys[0].Titulo, "rwx (anônima)") {
		t.Errorf("YARA na memória: %+v (avisos %v)", ys, r.Avisos)
	}
}

// TestMontarColetaDoLab monta, a partir da imagem inteira de lab/memoria
// (PENTEFINO_MEMORIA_LAB), uma coleta como a que o coletor gravaria, na pasta
// PENTEFINO_MEMORIA_COLETA, para rodar o "pentefino analisar" de verdade em
// cima dela (com o YARA de verdade, por exemplo). Roteiro em lab/ROTEIRO.md.
func TestMontarColetaDoLab(t *testing.T) {
	lab, destino := os.Getenv("PENTEFINO_MEMORIA_LAB"), os.Getenv("PENTEFINO_MEMORIA_COLETA")
	if lab == "" || destino == "" {
		t.Skip("PENTEFINO_MEMORIA_LAB e PENTEFINO_MEMORIA_COLETA não definidos")
	}
	ler := func(nome string) []byte {
		b, err := os.ReadFile(filepath.Join(lab, nome))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	ram := ler("ram.bruta")
	cab := make([]byte, 32) // cabeçalho LiME de uma faixa só, do endereço 0
	binary.LittleEndian.PutUint32(cab[0:], 0x4C694D45)
	binary.LittleEndian.PutUint32(cab[4:], 1)
	binary.LittleEndian.PutUint64(cab[16:], uint64(len(ram))-1)
	var procs, con bytes.Buffer
	procs.WriteString(procHdr)
	for _, l := range strings.Split(strings.TrimSpace(string(ler("processos.txt"))), "\n") {
		if c := strings.Split(l, "|"); len(c) == 5 && c[2] != "" {
			procs.WriteString(strings.Join([]string{c[0], c[1], c[2], strings.TrimSpace(c[4]), "2027-01-10T03:00:00Z", c[3],
				fmt.Sprint(strings.HasSuffix(c[3], "(deleted)")), "", "", "/"}, ",") + "\n")
		}
	}
	con.WriteString("protocolo,endereco_local,porta_local,endereco_remoto,porta_remota,estado,uid,inode,pid,processo\n")
	for _, l := range strings.Split(strings.TrimSpace(string(ler("proc_net_tcp.txt"))), "\n")[1:] {
		if c := strings.Fields(l); len(c) >= 10 {
			porta := func(s string) string {
				n, _ := strconv.ParseUint(s[strings.IndexByte(s, ':')+1:], 16, 16)
				return fmt.Sprint(n)
			}
			con.WriteString(strings.Join([]string{"tcp", "127.0.0.1", porta(c[1]), "127.0.0.1", porta(c[2]), c[3], "0", c[9], "", ""}, ",") + "\n")
		}
	}
	dir := coletaFalsaHost(t, "linux", "alvo-memoria", "lab-memoria", map[string]string{
		arqRAM: string(cab) + string(ram), arqBTF: string(ler("btf_vmlinux")), arqKallsyms: string(ler("kallsyms")),
		"processos/processos_proc.csv": procs.String(), "sistema/modules.txt": string(ler("modulos.txt")), "rede/conexoes_proc.csv": con.String()})
	os.RemoveAll(destino)
	if err := os.Rename(dir, destino); err != nil {
		if err = os.CopyFS(destino, os.DirFS(dir)); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("coleta montada em %s", destino)
}
