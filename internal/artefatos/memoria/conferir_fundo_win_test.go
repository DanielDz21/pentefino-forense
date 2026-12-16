package memoria

import (
	"bytes"
	"os"
	"strconv"
	"strings"
	"testing"
)

// conferirFundoWindows compara com a referência o que a leitura mais funda
// tira da imagem: os módulos do kernel (linhas DRIVER, que o Windows devolveu
// por NtQuerySystemInformation no mesmo instante) e o conteúdo da região
// injetada no processo de teste (linha RWX). Devolve os módulos da lista e os
// que só a varredura achou.
func conferirFundoWindows(t *testing.T, w *Windows, ps []ProcessoWindows, arq string) (ms, fora []ModuloWindows) {
	t.Helper()
	b, err := os.ReadFile(arq)
	if err != nil {
		t.Fatal(err)
	}
	ms, err = w.Modulos()
	if err != nil {
		t.Fatalf("módulos do kernel: %v (%d lidos)", err, len(ms))
	}
	porBase := map[uint64]ModuloWindows{}
	for _, m := range ms {
		porBase[m.Base] = m
	}
	var drivers, iguais int
	var pidRWX, endRWX string
	naReferencia := map[uint64]bool{}
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n") {
		c := strings.Split(l, "|")
		switch c[0] {
		case "RWX":
			pidRWX, endRWX = c[1], c[2]
		case "DRIVER": // DRIVER|base|tamanho|caminho
			drivers++
			base, _ := strconv.ParseUint(c[1], 16, 64)
			tam, _ := strconv.ParseUint(c[2], 16, 64)
			naReferencia[base] = true
			m, ok := porBase[base]
			nome := c[3][strings.LastIndexAny(c[3], `\/`)+1:]
			switch {
			case !ok:
				t.Errorf("módulo da referência fora da lista lida da memória: %s", l)
			// o nome do registro pode ser outro (kdcom.dll para o arquivo kd.dll):
			// o que o Windows informa é o caminho
			case m.Tamanho != tam || !strings.EqualFold(m.Caminho, c[3]) || m.Nome == "" || !strings.HasSuffix(strings.ToLower(m.Caminho), strings.ToLower(nome)):
				t.Errorf("módulo diferente:\n  memória:    %x %x %s (%s)\n  referência: %s", m.Base, m.Tamanho, m.Nome, m.Caminho, l)
			default:
				iguais++
			}
		}
	}
	for _, m := range ms {
		if !naReferencia[m.Base] {
			t.Errorf("módulo na lista da memória e fora da referência: %x %s", m.Base, m.Nome)
		}
		if !m.NaLista {
			t.Errorf("módulo da lista sem a marca: %+v", m)
		}
	}
	if drivers < 50 || iguais != drivers || ms[0].Nome != "ntoskrnl.exe" || ms[0].Base != w.Base || !ms[0].Carregado {
		t.Errorf("módulos: %d na referência, %d iguais; primeiro da lista: %+v (kernel em %x)", drivers, iguais, ms[0], w.Base)
	}
	if fora, err = w.VarrerModulos(ms); err != nil {
		t.Fatal(err)
	}
	escondidos := 0
	for _, m := range fora {
		if m.Escondido() {
			escondidos++
			t.Errorf("módulo carregado fora da lista do kernel numa máquina limpa: %x %x %s", m.Base, m.Tamanho, m.Nome)
		}
	}
	t.Logf("módulos do kernel: %d na lista, %d na referência, %d iguais; registros só na varredura: %d (carregados: %d)", len(ms), drivers, iguais, len(fora), escondidos)

	// a região injetada: 8 KiB, as duas páginas na memória, com o conteúdo gravado
	achou := false
	for _, p := range ps {
		if itoa(p.PID) != pidRWX {
			continue
		}
		for _, r := range p.Regioes {
			if itoaHex(r.Inicio) != endRWX {
				continue
			}
			achou = true
			c, paginas := w.LerRegiao(p, r, 1<<20)
			if len(c) != 8192 || paginas != 2 || c[0] != 0x90 || c[63] != 0x90 || !bytes.HasPrefix(c[64:], []byte(marcaInjetada)) || !bytes.HasPrefix(c[4096+64:], []byte(marcaInjetada)) {
				t.Errorf("conteúdo da região injetada: %d bytes, %d páginas, começo % x", len(c), paginas, c[:min(len(c), 16)])
			}
			if c, _ := w.LerRegiao(p, r, 4096); len(c) != 4096 {
				t.Errorf("corte em 4096 bytes devolveu %d", len(c))
			}
		}
	}
	if !achou {
		t.Errorf("região injetada %s do processo %s não encontrada", endRWX, pidRWX)
	}
	return ms, fora
}
