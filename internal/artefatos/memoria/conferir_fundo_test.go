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

// MarcaInjetada é o texto que lab/memoria/alvo.c grava na região anônima de
// leitura, escrita e execução.
const marcaInjetada = "PENTEFINO-LAB-MEMORIA-INJETADA"

// conferirFundo compara módulos do kernel, soquetes e conteúdo de região com
// o que a máquina de teste informou no mesmo instante: modulos.txt
// (/proc/modules), sys_module.txt (ls /sys/module), proc_net_tcp.txt
// (/proc/net/tcp) e sockets.txt (os descritores de soquete de /proc/PID/fd).
func conferirFundo(t *testing.T, k *Kernel, ps []Processo, dir string) {
	t.Helper()
	ler := func(nome string) []string {
		b, err := os.ReadFile(filepath.Join(dir, nome))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(strings.TrimSpace(string(b)), "\n")
	}

	// Módulos: a lista da memória é a do /proc/modules, com base e tamanho; o
	// que está fora dela mas em /sys/module é o módulo que se escondeu.
	ms, err := k.Modulos()
	if err != nil {
		t.Fatal(err)
	}
	var naLista, quer, escondidos []string
	noSys := map[string]bool{}
	for _, l := range ler("sys_module.txt") {
		noSys[strings.TrimSpace(l)] = true
	}
	for _, l := range ler("modulos.txt") {
		c := strings.Fields(l) // nome tamanho usos dependentes estado endereço [marcas]
		if len(c) >= 6 {
			quer = append(quer, fmt.Sprintf("%s %s %s", c[0], c[1], c[5]))
		}
	}
	for _, m := range ms {
		if !noSys[m.Nome] {
			t.Errorf("módulo %s lido da memória não está em /sys/module", m.Nome)
		}
		if m.NaLista {
			naLista = append(naLista, fmt.Sprintf("%s %d 0x%016x", m.Nome, m.Tamanho, m.Base))
		} else {
			escondidos = append(escondidos, m.Nome)
		}
		if strings.HasPrefix(m.Nome, "pentefino_lab") != m.ForaDaArvore {
			t.Errorf("módulo %s: fora da árvore = %v", m.Nome, m.ForaDaArvore)
		}
	}
	sort.Strings(quer)
	sort.Strings(naLista)
	if strings.Join(quer, "\n") != strings.Join(naLista, "\n") {
		t.Errorf("módulos diferentes:\n  memória:\n    %s\n  /proc/modules:\n    %s", strings.Join(naLista, "\n    "), strings.Join(quer, "\n    "))
	}
	if len(quer) < 2 || strings.Join(escondidos, ",") != "pentefino_lab_oculto" {
		t.Errorf("módulos escondidos: %v (esperado só pentefino_lab_oculto); na lista: %d", escondidos, len(quer))
	}
	t.Logf("módulos: %d na lista, iguais ao /proc/modules; escondido: %v", len(naLista), escondidos)

	// Soquetes: todo descritor de soquete de /proc/PID/fd, com o mesmo inode;
	// os de TCP, com endereços, portas e estado iguais aos do /proc/net/tcp.
	ss, err := k.Soquetes(ps)
	if err != nil {
		t.Fatal(err)
	}
	var tem, ref []string
	porInode := map[uint64]Soquete{}
	for _, s := range ss {
		tem = append(tem, fmt.Sprintf("%d|%d|socket:[%d]", s.PID, s.Descritor, s.Inode))
		if !s.RedeConhecida || !s.RedePrincipal {
			t.Errorf("soquete %+v: devia ser do espaço de rede inicial", s)
		}
		porInode[s.Inode] = s
	}
	for _, l := range ler("sockets.txt") {
		if l != "" {
			ref = append(ref, l)
		}
	}
	sort.Strings(tem)
	sort.Strings(ref)
	if strings.Join(tem, "\n") != strings.Join(ref, "\n") || len(ref) < 4 {
		t.Errorf("soquetes diferentes:\n  memória:\n    %s\n  /proc/PID/fd:\n    %s", strings.Join(tem, "\n    "), strings.Join(ref, "\n    "))
	}
	estados := map[string]string{"01": "estabelecida", "0A": "escuta"}
	nTCP := 0
	for _, l := range ler("proc_net_tcp.txt")[1:] {
		c := strings.Fields(l) // n: local remoto estado ... inode na coluna 10
		if len(c) < 10 {
			continue
		}
		inode, _ := strconv.ParseUint(c[9], 10, 64)
		s, ok := porInode[inode]
		quer := c[1] + " " + c[2] + " " + estados[c[3]]
		if got := hexDoProc(s.Local, s.PortaLocal) + " " + hexDoProc(s.Remoto, s.PortaRem) + " " + s.Estado; !ok || got != quer || s.Tipo != "tcp" {
			t.Errorf("conexão TCP do inode %d: memória %q (%+v), /proc/net/tcp %q", inode, got, s, quer)
		}
		nTCP++
	}
	udp := false
	for _, s := range ss {
		if s.Tipo == "udp" && s.PortaLocal == 5353 && s.Local == "0.0.0.0" && s.Processo == "alvo" {
			udp = true
		}
	}
	if nTCP != 3 || !udp {
		t.Errorf("cenários de rede: %d conexões TCP conferidas (esperado 3), porta UDP 5353 achada: %v", nTCP, udp)
	}
	t.Logf("soquetes: %d, iguais aos de /proc/PID/fd; %d de TCP iguais ao /proc/net/tcp", len(ss), nTCP)

	// Conteúdo: a região injetada do "alvo rwx" tem a marca e o resto em 0x90.
	achou := false
	for _, p := range ps {
		if p.LinhaDeComando != "/bin/alvo rwx" {
			continue
		}
		for _, r := range p.Regioes {
			if r.Arquivo != "" || !r.Execucao || !r.Escrita {
				continue
			}
			b, lidas := k.LerRegiao(p, r, 1<<20)
			if lidas != 2 || len(b) != 8192 || !bytes.Equal(b[64:64+len(marcaInjetada)], []byte(marcaInjetada)) || b[0] != 0x90 || b[8191] != 0x90 {
				t.Errorf("região injetada: %d páginas lidas, %d bytes, início % x", lidas, len(b), b[:min(len(b), 8)])
			}
			achou = true
		}
	}
	if !achou {
		t.Error("região injetada do alvo rwx não encontrada")
	}
}

// hexDoProc escreve endereço e porta como o /proc/net/tcp: o endereço IPv4 na
// ordem dos bytes da memória e a porta em hexadecimal.
func hexDoProc(ip string, porta int) string {
	var a, b, c, d int
	if ip != "" {
		fmt.Sscanf(ip, "%d.%d.%d.%d", &a, &b, &c, &d)
	}
	return fmt.Sprintf("%02X%02X%02X%02X:%04X", d, c, b, a, porta)
}
