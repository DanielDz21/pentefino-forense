package collector

import (
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"fmt"
	"io"
	"strings"
)

// Módulos do kernel do Windows (o kernel, a HAL e os drivers carregados), como
// o próprio Windows informa por NtQuerySystemInformation. A análise compara
// esta relação com a lista de módulos lida da imagem de memória.

// moduloDoKernel é um registro RTL_PROCESS_MODULE_INFORMATION.
type moduloDoKernel struct {
	Base, Bytes uint64
	Ordem       int
	Caminho     string
}

const tamRegistroModulo = 296 // em 64 bits: base em 16, tamanho em 24, ordem de carga em 32, caminho em 40

// lerModulosDoKernel interpreta o que NtQuerySystemInformation devolve para a
// classe SystemModuleInformation: a quantidade e os registros.
func lerModulosDoKernel(b []byte) ([]moduloDoKernel, error) {
	if len(b) < 8 {
		return nil, fmt.Errorf("resposta curta (%d bytes)", len(b))
	}
	n := int(binary.LittleEndian.Uint32(b))
	if n < 0 || n > (len(b)-8)/tamRegistroModulo {
		return nil, fmt.Errorf("a resposta diz ter %d módulos e só cabem %d", n, (len(b)-8)/tamRegistroModulo)
	}
	out := make([]moduloDoKernel, 0, n)
	for i := 0; i < n; i++ {
		r := b[8+i*tamRegistroModulo:][:tamRegistroModulo]
		caminho := r[40:]
		if z := bytes.IndexByte(caminho, 0); z >= 0 {
			caminho = caminho[:z]
		}
		out = append(out, moduloDoKernel{Base: binary.LittleEndian.Uint64(r[16:]), Bytes: uint64(binary.LittleEndian.Uint32(r[24:])),
			Ordem: int(binary.LittleEndian.Uint16(r[32:])), Caminho: string(caminho)})
	}
	return out, nil
}

func gravarModulosDoKernel(w io.Writer, ms []moduloDoKernel) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"ordem", "base", "bytes", "nome", "caminho"})
	for _, m := range ms {
		nome := m.Caminho[strings.LastIndexAny(m.Caminho, `\/`)+1:]
		_ = cw.Write([]string{fmt.Sprint(m.Ordem), fmt.Sprintf("0x%x", m.Base), fmt.Sprint(m.Bytes), nome, m.Caminho})
	}
	cw.Flush()
	return cw.Error()
}
