package memoria

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// TestConferirComAMaquina compara a leitura da memória com o que a própria
// máquina virtual informou no mesmo instante (lab/memoria/gerar.sh). Só roda
// com PENTEFINO_MEMORIA_LAB apontando para a pasta gerada, porque a imagem
// inteira tem centenas de megabytes:
//
//	lab/memoria/gerar.sh /tmp/mem && tar -xf /tmp/mem/ref.tar -C /tmp/mem
//	PENTEFINO_MEMORIA_LAB=/tmp/mem go test ./internal/artefatos/memoria -run ConferirComAMaquina -v
func TestConferirComAMaquina(t *testing.T) {
	dir := os.Getenv("PENTEFINO_MEMORIA_LAB")
	if dir == "" {
		t.Skip("PENTEFINO_MEMORIA_LAB não definido")
	}
	f, err := os.Open(filepath.Join(dir, "ram.bruta"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, _ := f.Stat()
	img, _ := AbrirBruta(f, st.Size())
	k, ps := abrirDoLab(t, img, dir)
	t.Logf("%s (paginação de %d níveis)", k.Versao, k.niveis)
	conferirComReferencia(t, ps, dir)
	conferirFundo(t, k, ps, dir)
}

func abrirDoLab(t testing.TB, img *Imagem, dir string) (*Kernel, []Processo) {
	t.Helper()
	btf, err := os.ReadFile(filepath.Join(dir, "btf_vmlinux"))
	if err != nil {
		t.Fatalf("%v (falta extrair o ref.tar na pasta?)", err)
	}
	tipos, err := LerBTF(btf)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := os.ReadFile(filepath.Join(dir, "kallsyms"))
	if err != nil {
		t.Fatal(err)
	}
	simb, err := LerKallsyms(bytes.NewReader(ks))
	if err != nil {
		t.Fatal(err)
	}
	k, err := AbrirKernel(img, tipos, simb)
	if err != nil {
		t.Fatal(err)
	}
	ps, err := k.Processos(true)
	if err != nil {
		t.Fatal(err)
	}
	return k, ps
}

// conferirComReferencia compara processos e mapas com processos.txt e
// mapas.txt, gravados pelo init da máquina de teste.
func conferirComReferencia(t *testing.T, ps []Processo, dir string) {
	t.Helper()
	ref, err := os.ReadFile(filepath.Join(dir, "processos.txt"))
	if err != nil {
		t.Fatal(err)
	}
	porPID := map[int]Processo{}
	for _, p := range ps {
		porPID[p.PID] = p
	}
	nRef, diferentes := 0, 0
	for _, l := range strings.Split(strings.TrimSpace(string(ref)), "\n") {
		c := strings.Split(l, "|") // pid|ppid|comm|exe|uid
		if len(c) != 5 || c[2] == "" {
			continue // processo que terminou enquanto o init listava
		}
		pid, _ := strconv.Atoi(c[0])
		ppid, _ := strconv.Atoi(c[1])
		if c[2] == "cat" || c[2] == "cut" || c[2] == "grep" || c[2] == "readlink" {
			continue // os comandos da própria listagem
		}
		nRef++
		p, ok := porPID[pid]
		exe := strings.TrimSuffix(c[3], " (deleted)")
		switch {
		case !ok:
			t.Errorf("processo %d (%s) da referência não está na lista da memória", pid, c[2])
			diferentes++
		case !mesmoNome(p, c[2]) || p.PPID != ppid || fmt.Sprint(p.UID) != strings.TrimSpace(c[4]) || p.Executavel != exe || p.ExecutavelApagado != strings.HasSuffix(c[3], " (deleted)"):
			t.Errorf("processo %d diferente:\n  memória:    %s ppid=%d uid=%d exe=%q apagado=%v\n  referência: %s", pid, p.Nome, p.PPID, p.UID, p.Executavel, p.ExecutavelApagado, l)
			diferentes++
		}
	}
	if nRef < 5 {
		t.Fatalf("referência com só %d processos", nRef)
	}
	t.Logf("processos: %d na memória, %d na referência, %d diferentes", len(ps), nRef, diferentes)

	mapas, err := os.ReadFile(filepath.Join(dir, "mapas.txt"))
	if err != nil {
		t.Fatal(err)
	}
	nReg, regDif := 0, 0
	for _, bloco := range strings.Split(string(mapas), "== ")[1:] {
		linhas := strings.Split(strings.TrimSpace(bloco), "\n")
		pid, _ := strconv.Atoi(linhas[0])
		var quer []string
		for _, l := range linhas[1:] {
			c := strings.Fields(l) // faixa perms deslocamento dev inode [nome]
			if len(c) < 5 {
				continue
			}
			nome := ""
			if len(c) > 5 && strings.HasPrefix(c[5], "/") {
				nome = strings.Join(c[5:], " ")
			}
			quer = append(quer, c[0]+" "+c[1][:3]+" "+nome)
		}
		var tem []string
		for _, r := range porPID[pid].Regioes {
			perm := []byte("---")
			if r.Leitura {
				perm[0] = 'r'
			}
			if r.Escrita {
				perm[1] = 'w'
			}
			if r.Execucao {
				perm[2] = 'x'
			}
			nome := r.Arquivo
			if r.ArquivoApagado {
				nome += " (deleted)"
			}
			tem = append(tem, fmt.Sprintf("%08x-%08x %s %s", r.Inicio, r.Fim, perm, nome))
		}
		// [vsyscall] é uma página fixa do kernel, não uma região do processo
		quer = filtrar(quer, func(s string) bool { return !strings.HasPrefix(s, "ffffffffff600000-") })
		sort.Strings(quer)
		sort.Strings(tem)
		nReg += len(quer)
		if strings.Join(quer, "\n") != strings.Join(tem, "\n") {
			regDif++
			t.Errorf("regiões do processo %d diferentes:\n  memória:\n    %s\n  referência:\n    %s", pid, strings.Join(tem, "\n    "), strings.Join(quer, "\n    "))
		}
	}
	if nReg == 0 {
		t.Fatal("referência sem mapas")
	}
	t.Logf("regiões: %d linhas de /proc/PID/maps conferidas, %d processos com diferença", nReg, regDif)
}

// mesmoNome compara o comm da memória com o do /proc. Em thread do kernel o
// /proc mostra o nome inteiro (e, nos kworker, o trabalho em curso), enquanto
// o comm tem 15 letras.
func mesmoNome(p Processo, ref string) bool {
	if !p.DoKernel {
		return p.Nome == ref
	}
	return strings.HasPrefix(ref, p.Nome)
}

func filtrar(xs []string, manter func(string) bool) []string {
	var out []string
	for _, x := range xs {
		if manter(x) {
			out = append(out, x)
		}
	}
	return out
}
