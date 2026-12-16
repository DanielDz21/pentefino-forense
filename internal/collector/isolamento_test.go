package collector

import (
	"bytes"
	"context"
	"encoding/csv"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
)

func TestIsolamentoDosProcessos(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links simbólicos de /proc")
	}
	proc := t.TempDir()
	criar := func(pid int, cgroup string, ns map[string]string) {
		base := filepath.Join(proc, strconv.Itoa(pid))
		os.MkdirAll(filepath.Join(base, "ns"), 0o755)
		if cgroup != "" {
			os.WriteFile(filepath.Join(base, "cgroup"), []byte(cgroup), 0o644)
		}
		for n, v := range ns {
			os.Symlink(n+":["+v+"]", filepath.Join(base, "ns", n))
		}
	}
	criar(1, "0::/init.scope\n", map[string]string{"mnt": "4026531841", "pid": "4026531836"})
	// cgroup v1: vale a linha mais longa, a que tem o contêiner
	criar(4321, "12:pids:/docker/abc123\n1:name=systemd:/docker/abc123def456\n0::/\n", map[string]string{"mnt": "4026532500", "pid": "4026532503"})
	criar(77, "", nil) // processo que sumiu no meio da leitura: sem linha
	os.MkdirAll(filepath.Join(proc, "sys"), 0o755)

	var b bytes.Buffer
	if err := gravarIsolamento(context.Background(), proc, &b); err != nil {
		t.Fatal(err)
	}
	ls, err := csv.NewReader(&b).ReadAll()
	if err != nil || len(ls) != 3 {
		t.Fatalf("linhas: %v %v", ls, err)
	}
	if ls[0][0] != "pid" || ls[0][1] != "cgroup" || ls[0][2] != "ns_mnt" || ls[0][3] != "ns_pid" {
		t.Errorf("cabeçalho: %v", ls[0])
	}
	if ls[1][0] != "1" || ls[1][1] != "/init.scope" || ls[1][2] != "4026531841" || ls[1][3] != "4026531836" || ls[1][4] != "" {
		t.Errorf("PID 1: %v", ls[1])
	}
	if ls[2][0] != "4321" || ls[2][1] != "/docker/abc123def456" || ls[2][2] != "4026532500" {
		t.Errorf("contêiner: %v", ls[2])
	}
}

func TestIsolamentoDaPropriaMaquina(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("só no Linux")
	}
	var b bytes.Buffer
	if err := gravarIsolamento(context.Background(), "/proc", &b); err != nil {
		t.Fatal(err)
	}
	ls, _ := csv.NewReader(&b).ReadAll()
	eu := strconv.Itoa(os.Getpid())
	for _, l := range ls {
		if l[0] == eu {
			if l[2] == "" {
				t.Errorf("o próprio processo devia ter espaço de montagem: %v", l)
			}
			return
		}
	}
	t.Error("o próprio processo não apareceu")
}
