package collector

import (
	"context"
	"fmt"
	"io"
	"syscall"
	"unsafe"
)

var ntQuerySystemInformation = syscall.NewLazyDLL("ntdll.dll").NewProc("NtQuerySystemInformation")

// modulosDoKernel pede ao Windows a relação de módulos do kernel. Sem
// privilégio de administrador o Windows devolve os nomes com a base zerada.
func modulosDoKernel(_ context.Context, _ Env, w io.Writer) error {
	const classeModulos, bufferPequeno = 11, 0xC0000004
	b := make([]byte, 256<<10)
	for {
		var preciso uint32
		r, _, _ := ntQuerySystemInformation.Call(classeModulos, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), uintptr(unsafe.Pointer(&preciso)))
		if uint32(r) == bufferPequeno && len(b) < 64<<20 {
			b = make([]byte, max(2*len(b), int(preciso)+4096))
			continue
		}
		if r != 0 {
			return fmt.Errorf("NtQuerySystemInformation devolveu %#x", uint32(r))
		}
		break
	}
	ms, err := lerModulosDoKernel(b)
	if err != nil {
		return err
	}
	return gravarModulosDoKernel(w, ms)
}
