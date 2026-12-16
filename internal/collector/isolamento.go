package collector

import (
	"context"
	"encoding/csv"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// espacosDeNomes são os espaços de nomes gravados por processo, na ordem das
// colunas do CSV.
var espacosDeNomes = []string{"mnt", "pid", "net", "user", "uts", "ipc", "cgroup"}

// isolamentoDosProcessos grava, por processo, o grupo de controle (cgroup) e
// os espaços de nomes em que ele roda. É o que diz se um processo pertence a
// um contêiner e se continua isolado: processo no grupo de um contêiner e no
// espaço de montagem da máquina saiu do isolamento.
func isolamentoDosProcessos(ctx context.Context, env Env, w io.Writer) error {
	return gravarIsolamento(ctx, "/proc", w)
}

func gravarIsolamento(ctx context.Context, proc string, w io.Writer) error {
	entradas, err := os.ReadDir(proc)
	if err != nil {
		return err
	}
	var pids []int
	for _, e := range entradas {
		if pid, err := strconv.Atoi(e.Name()); err == nil {
			pids = append(pids, pid)
		}
	}
	sort.Ints(pids)
	cw := csv.NewWriter(w)
	cab := []string{"pid", "cgroup"}
	for _, n := range espacosDeNomes {
		cab = append(cab, "ns_"+n)
	}
	_ = cw.Write(cab)
	for _, pid := range pids {
		if ctx.Err() != nil {
			break
		}
		base := filepath.Join(proc, strconv.Itoa(pid))
		linha := []string{strconv.Itoa(pid), cgroupDoProcesso(base)}
		algum := linha[1] != ""
		for _, n := range espacosDeNomes {
			// o destino do link é "mnt:[4026531841]"; fica só o número
			alvo, _ := os.Readlink(filepath.Join(base, "ns", n))
			if i := strings.IndexByte(alvo, '['); i >= 0 {
				alvo = strings.TrimSuffix(alvo[i+1:], "]")
			}
			algum = algum || alvo != ""
			linha = append(linha, alvo)
		}
		if algum {
			_ = cw.Write(linha)
		}
	}
	cw.Flush()
	return cw.Error()
}

// cgroupDoProcesso devolve o caminho do grupo de controle. No cgroup v2 há
// uma linha só ("0::/caminho"); no v1 há uma por controlador, e vale a mais
// longa, que é a que traz a identificação do contêiner.
func cgroupDoProcesso(base string) string {
	b, err := os.ReadFile(filepath.Join(base, "cgroup"))
	if err != nil {
		return ""
	}
	if len(b) > 64<<10 {
		b = b[:64<<10]
	}
	melhor := ""
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.SplitN(l, ":", 3)
		if len(f) == 3 && len(f[2]) > len(melhor) {
			melhor = f[2]
		}
	}
	return melhor
}
