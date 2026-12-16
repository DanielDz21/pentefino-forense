package collector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const mountinfoDeTeste = `22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
413 22 0:60 / /var/lib/docker/overlay2/aaa/merged rw,relatime shared:200 - overlay overlay rw,lowerdir=/var/lib/docker/overlay2/l/X:/var/lib/docker/overlay2/l/Y,upperdir=/var/lib/docker/overlay2/aaa/diff,workdir=/var/lib/docker/overlay2/aaa/work
500 22 0:71 / /run/containerd/io.containerd.runtime.v2.task/k8s.io/0123abcd/rootfs rw,relatime shared:300 - overlay overlay rw,lowerdir=/a:/b,upperdir=/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/42/fs,workdir=/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/42/work
501 22 0:72 / /mnt/com\040espaco rw - overlay overlay rw,lowerdir=/a,upperdir=/dados/camada\040nova,workdir=/w
502 22 0:73 / /so/leitura ro - overlay overlay ro,lowerdir=/a:/b
503 22 0:74 / /var/lib/docker/overlay2/aaa/merged2 rw - overlay overlay rw,lowerdir=/a,upperdir=/var/lib/docker/overlay2/aaa/diff,workdir=/w
linha quebrada
`

func TestLerMontagensOverlay(t *testing.T) {
	ms := lerMontagensOverlay(strings.NewReader(mountinfoDeTeste))
	if len(ms) != 3 {
		t.Fatalf("montagens: %+v", ms)
	}
	if ms[0].Ponto != "/var/lib/docker/overlay2/aaa/merged" || ms[0].Camada != "/var/lib/docker/overlay2/aaa/diff" {
		t.Errorf("docker: %+v", ms[0])
	}
	if !strings.HasSuffix(ms[1].Ponto, "/0123abcd/rootfs") || !strings.HasSuffix(ms[1].Camada, "/snapshots/42/fs") {
		t.Errorf("containerd: %+v", ms[1])
	}
	if ms[2].Ponto != "/mnt/com espaco" || ms[2].Camada != "/dados/camada nova" {
		t.Errorf("caminho com espaço: %+v", ms[2])
	}
	// raiz da máquina em overlay (mídia de instalação) não é contêiner
	if ms := lerMontagensOverlay(strings.NewReader("1 0 0:1 / / rw - overlay overlay rw,lowerdir=/a,upperdir=/cow,workdir=/w\n")); len(ms) != 0 {
		t.Errorf("a raiz não devia entrar: %+v", ms)
	}
}

func TestCamadaGravavel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("modos de arquivo do Unix")
	}
	cam := t.TempDir()
	os.MkdirAll(filepath.Join(cam, "usr", "bin"), 0o755)
	os.MkdirAll(filepath.Join(cam, "tmp", ".x"), 0o755)
	os.WriteFile(filepath.Join(cam, "usr", "bin", "minerador"), []byte("\x7fELF\x02\x01\x01resto"), 0o755)
	os.WriteFile(filepath.Join(cam, "tmp", ".x", "s.sh"), []byte("#!/bin/sh\necho oi\n"), 0o644)
	os.WriteFile(filepath.Join(cam, "tmp", "dados.txt"), []byte("texto comum"), 0o644)
	os.Symlink("/bin/sh", filepath.Join(cam, "tmp", "atalho"))
	fora := t.TempDir()
	os.WriteFile(filepath.Join(fora, "segredo"), []byte("fora da camada"), 0o644)
	os.Symlink(fora, filepath.Join(cam, "saida")) // link para fora: não pode ser seguido

	var b bytes.Buffer
	if err := gravarCamadas(context.Background(), []montagemOverlay{{Ponto: "/merged", Camada: cam}, {Ponto: "/x", Camada: filepath.Join(cam, "nao-existe")}}, &b); err != nil {
		t.Fatal(err)
	}
	por := map[string]entradaDeCamada{}
	var resumos []entradaDeCamada
	sc := bufio.NewScanner(&b)
	for sc.Scan() {
		var e entradaDeCamada
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("%s: %v", sc.Text(), err)
		}
		if e.Caminho == "" {
			resumos = append(resumos, e)
		} else {
			por[e.Caminho] = e
		}
	}
	if len(resumos) != 2 || *resumos[0].Entradas != 5 || resumos[0].Erro != "" || resumos[1].Erro == "" || *resumos[1].Entradas != 0 {
		t.Errorf("resumos: %+v", resumos)
	}
	if e := por["/usr/bin/minerador"]; !e.Executavel || !e.ELF || len(e.SHA256) != 64 || e.Tipo != "arquivo" || e.Bytes != 12 {
		t.Errorf("binário: %+v", e)
	}
	if e := por["/tmp/.x/s.sh"]; e.Executavel || !e.Script || e.SHA256 == "" {
		t.Errorf("script sem a marca de execução ainda é examinado: %+v", e)
	}
	if e := por["/tmp/dados.txt"]; e.Executavel || e.ELF || e.Script || e.SHA256 != "" {
		t.Errorf("arquivo comum não leva hash: %+v", e)
	}
	if e := por["/tmp/atalho"]; e.Tipo != "link" || e.Destino != "/bin/sh" {
		t.Errorf("link: %+v", e)
	}
	if e := por["/saida"]; e.Tipo != "link" {
		t.Errorf("link para fora: %+v", e)
	}
	if _, ok := por["/saida/segredo"]; ok {
		t.Error("a listagem saiu da camada por um link")
	}
}

func TestCamadaCortada(t *testing.T) {
	cam := t.TempDir()
	for i := 0; i < 30; i++ {
		os.WriteFile(filepath.Join(cam, "a"+string(rune('a'+i))), []byte("x"), 0o644)
	}
	es, cortada, err := listarCamada(context.Background(), montagemOverlay{Ponto: "/m", Camada: cam}, 10)
	if err != nil || !cortada || len(es) != 10 {
		t.Errorf("%d entradas, cortada %v, erro %v", len(es), cortada, err)
	}
}

func FuzzMontagensOverlay(f *testing.F) {
	f.Add(mountinfoDeTeste)
	f.Add("1 2 3 / /a\\04 rw - overlay overlay upperdir=\\777\\0,upperdir=")
	f.Fuzz(func(t *testing.T, s string) {
		for _, m := range lerMontagensOverlay(strings.NewReader(s)) {
			if m.Camada == "" || m.Ponto == "/" {
				t.Errorf("montagem inválida aceita: %+v", m)
			}
		}
	})
}
