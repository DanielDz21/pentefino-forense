package collector

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestModulosDoKernel(t *testing.T) {
	reg := func(base uint64, tam uint32, ordem uint16, caminho string) []byte {
		r := make([]byte, tamRegistroModulo)
		binary.LittleEndian.PutUint64(r[16:], base)
		binary.LittleEndian.PutUint32(r[24:], tam)
		binary.LittleEndian.PutUint16(r[32:], ordem)
		copy(r[40:], caminho)
		return r
	}
	b := []byte{2, 0, 0, 0, 0, 0, 0, 0}
	b = append(b, reg(0xfffff80312600000, 0x1046000, 0, `\SystemRoot\system32\ntoskrnl.exe`)...)
	b = append(b, reg(0xfffff80315a10000, 0x2f1000, 1, `\SystemRoot\System32\drivers\tcpip.sys`)...)
	ms, err := lerModulosDoKernel(b)
	if err != nil || len(ms) != 2 || ms[1].Base != 0xfffff80315a10000 || ms[1].Bytes != 0x2f1000 || ms[1].Ordem != 1 || ms[0].Caminho != `\SystemRoot\system32\ntoskrnl.exe` {
		t.Fatalf("%v %+v", err, ms)
	}
	var csv bytes.Buffer
	if err := gravarModulosDoKernel(&csv, ms); err != nil || !strings.Contains(csv.String(), "1,0xfffff80315a10000,3084288,tcpip.sys,\\SystemRoot\\System32\\drivers\\tcpip.sys\n") {
		t.Errorf("%v\n%s", err, csv.String())
	}
	// resposta que mente a quantidade, ou curta, não pode passar do fim
	b[0] = 200
	if _, err := lerModulosDoKernel(b); err == nil {
		t.Error("quantidade maior que a resposta devia dar erro")
	}
	if _, err := lerModulosDoKernel(b[:5]); err == nil {
		t.Error("resposta curta devia dar erro")
	}
}

func FuzzModulosDoKernel(f *testing.F) {
	f.Add(make([]byte, 8+tamRegistroModulo))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = lerModulosDoKernel(b) })
}
