package memoria

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Conferência com a máquina Windows de laboratório (lab/memoria/windows): a
// imagem inteira, o PDB do kernel dela e o que o próprio Windows informou no
// mesmo instante. Só roda com PENTEFINO_MEMORIA_LAB_WIN apontando para a pasta
// com ram.bruta, referencia.txt e ntkrnlmp.pdb.
func TestConferirComAMaquinaWindows(t *testing.T) {
	dir := os.Getenv("PENTEFINO_MEMORIA_LAB_WIN")
	if dir == "" {
		t.Skip("PENTEFINO_MEMORIA_LAB_WIN não definido")
	}
	f, err := os.Open(filepath.Join(dir, "ram.bruta"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, _ := f.Stat()
	img, _ := AbrirBruta(f, st.Size())
	v, err := VarrerWindows(img)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("tabelas de páginas candidatas: %d; kernels: %v", len(v.DTBs), v.Kernels)
	pdb, err := os.ReadFile(filepath.Join(dir, "ntkrnlmp.pdb"))
	if err != nil {
		t.Fatalf("%v (baixe o PDB do kernel %v)", err, v.Kernels)
	}
	p, err := LerPDB(pdb)
	if err != nil {
		t.Fatal(err)
	}
	pf, err := p.Perfil()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("perfil %s: %d campos", pf.GUID, len(pf.Campos))
	w, err := AbrirWindows(img, v, pf)
	if err != nil {
		t.Fatal(err)
	}
	ps, err := w.Processos(true)
	if err != nil {
		t.Fatal(err)
	}
	fora, err := w.VarrerProcessos(ps, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("kernel em %#x; %d processos na lista, %d só na varredura", w.Base, len(ps), len(fora))
	conferirComReferenciaWindows(t, ps, fora, filepath.Join(dir, "referencia.txt"))
	conferirFundoWindows(t, w, ps, filepath.Join(dir, "referencia.txt"))
}

// conferirComReferenciaWindows compara a leitura com o que o Windows informou
// (linhas PROC, RWX, LIMPO e MODULO do lab/memoria/windows/preparar.ps1).
func conferirComReferenciaWindows(t *testing.T, ps, fora []ProcessoWindows, arq string) {
	t.Helper()
	b, err := os.ReadFile(arq)
	if err != nil {
		t.Fatal(err)
	}
	porPID := map[string]ProcessoWindows{}
	for _, p := range ps {
		porPID[itoa(p.PID)] = p
	}
	semDispositivo := func(s string) string { // \Device\HarddiskVolume2\Windows\x -> \windows\x
		if i := strings.Index(s, `\Device\HarddiskVolume`); i == 0 {
			if j := strings.Index(s[len(`\Device\HarddiskVolume`):], `\`); j >= 0 {
				s = s[len(`\Device\HarddiskVolume`)+j:]
			}
		}
		return strings.ToLower(s)
	}
	var total, diferentes, exes, linhas, modulos, modulosAchados int
	var pidRWX, endRWX, pidLimpo string
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n") {
		c := strings.Split(l, "|")
		switch c[0] {
		case "ERRO":
			t.Errorf("a máquina de laboratório informou erro: %s", l)
		case "RWX":
			pidRWX, endRWX = c[1], c[2]
		case "LIMPO":
			pidLimpo = c[1]
		case "MODULO":
			modulos++
			for _, r := range porPID[c[1]].Regioes {
				if itoaHex(r.Inicio) == c[2] && !r.Privada && semDispositivo(r.Arquivo) == strings.ToLower(c[3][2:]) {
					modulosAchados++
				}
			}
		case "PROC": // PROC|pid|ppid|nome|exe|linha de comando
			if len(c) < 6 || c[1] == "0" {
				continue
			}
			total++
			p, ok := porPID[c[1]]
			nome := c[3]
			if len(nome) > 14 { // o kernel guarda 14 letras e o zero do fim
				nome = nome[:14]
			}
			switch {
			case !ok:
				diferentes++
				t.Errorf("processo %s (%s) da referência não está na lista lida da memória", c[1], c[3])
			// O Windows 10 e o 11 mostram "Memory Compression" para o processo
			// que no kernel se chama MemCompression (não tem executável).
			case p.Nome != nome && !(c[1] == "4" && p.Nome == "System") && !(p.Nome == "MemCompression" && c[3] == "Memory Compression") || itoa(p.PPID) != c[2]:
				diferentes++
				t.Errorf("processo %s diferente:\n  memória:    %s ppid=%d\n  referência: %s", c[1], p.Nome, p.PPID, l)
			default:
				if c[4] != "" {
					if semDispositivo(p.Executavel) == strings.ToLower(c[4][2:]) {
						exes++
					} else {
						t.Errorf("executável do processo %s: memória %q, referência %q", c[1], p.Executavel, c[4])
					}
				}
				// o Windows corta a linha de comando no primeiro zero; a memória tem o resto
				if cmd := strings.Join(c[5:], "|"); cmd != "" && (p.LinhaDeComando == strings.TrimSpace(cmd) || strings.HasPrefix(p.LinhaDeComando, cmd+" ")) {
					linhas++
				} else if cmd != "" {
					t.Logf("linha de comando do processo %s: memória %q, referência %q", c[1], p.LinhaDeComando, cmd)
				}
			}
		}
	}
	t.Logf("processos: %d na referência, %d diferentes; executável igual em %d; linha de comando igual em %d; módulos do processo de teste: %d de %d",
		total, diferentes, exes, linhas, modulosAchados, modulos)
	if total < 20 || modulos < 3 || modulosAchados != modulos {
		t.Errorf("referência curta ou módulos não encontrados entre as regiões (%d processos, %d de %d módulos)", total, modulosAchados, modulos)
	}
	// o cenário: uma região privada rwx de 8 KiB no endereço que o Windows devolveu, e nenhuma no processo limpo
	rwx := func(pid string) (n int, noEndereco bool) {
		for _, r := range porPID[pid].Regioes {
			if r.Privada && r.Protecao == "rwx" {
				n++
				noEndereco = noEndereco || (itoaHex(r.Inicio) == endRWX && r.Fim-r.Inicio == 8192)
			}
		}
		return
	}
	if n, ok := rwx(pidRWX); n != 1 || !ok {
		t.Errorf("processo %s: esperava uma região privada rwx em %s; achei %d (no endereço: %v)", pidRWX, endRWX, n, ok)
	}
	if n, _ := rwx(pidLimpo); n != 0 || len(porPID[pidLimpo].Regioes) < 5 {
		t.Errorf("processo limpo %s: %d regiões rwx privadas, %d regiões", pidLimpo, n, len(porPID[pidLimpo].Regioes))
	}
	// fora da lista só pode haver processo já terminado
	sort.Slice(fora, func(a, b int) bool { return fora[a].PID < fora[b].PID })
	for _, p := range fora {
		if p.Saida.IsZero() {
			t.Errorf("processo ativo fora da lista do kernel numa máquina limpa: %d %s (%d threads)", p.PID, p.Nome, p.Threads)
		}
	}
}

func itoa(v uint64) string    { return strings.TrimLeft(strings.ToUpper(itoaHexBase(v, 10)), " ") }
func itoaHex(v uint64) string { return itoaHexBase(v, 16) }
func itoaHexBase(v uint64, base uint64) string {
	if v == 0 {
		return "0"
	}
	var s []byte
	for ; v > 0; v /= base {
		s = append([]byte{"0123456789abcdef"[v%base]}, s...)
	}
	return string(s)
}
