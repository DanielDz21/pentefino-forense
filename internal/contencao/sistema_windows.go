//go:build windows

package contencao

import (
	"fmt"
	"os"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ntdll          = windows.NewLazySystemDLL("ntdll.dll")
	procSuspender  = ntdll.NewProc("NtSuspendProcess")
	procRetomar    = ntdll.NewProc("NtResumeProcess")
	direitoSuspend = uint32(0x0800) // PROCESS_SUSPEND_RESUME
)

// processos devolve nome e pai de cada processo.
func processos() map[int][2]string {
	m := map[int][2]string{}
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return m
	}
	defer windows.CloseHandle(h)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(h, &e); err == nil; err = windows.Process32Next(h, &e) {
		m[int(e.ProcessID)] = [2]string{windows.UTF16ToString(e.ExeFile[:]), strconv.Itoa(int(e.ParentProcessID))}
	}
	return m
}

func (sistemaReal) processo(pid int) (string, string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return "", "", fmt.Errorf("não existe ou não pode ser aberto: %w", err)
	}
	defer windows.CloseHandle(h)
	var criacao, saida, nucleo, usuario windows.Filetime
	if err := windows.GetProcessTimes(h, &criacao, &saida, &nucleo, &usuario); err != nil {
		return "", "", err
	}
	return strconv.FormatInt(criacao.Nanoseconds(), 10), processos()[pid][0], nil
}

func (sistemaReal) ancestrais() map[int]bool {
	m, ps := map[int]bool{}, processos()
	for pid := os.Getpid(); pid > 4 && !m[pid]; {
		m[pid] = true
		pai, err := strconv.Atoi(ps[pid][1])
		if err != nil {
			break
		}
		pid = pai
	}
	return m
}

func chamar(p *windows.LazyProc, pid int) error {
	h, err := windows.OpenProcess(direitoSuspend, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if st, _, _ := p.Call(uintptr(h)); st != 0 {
		return fmt.Errorf("%s devolveu 0x%08x", p.Name, uint32(st))
	}
	return nil
}

func (sistemaReal) suspender(pid int) error { return chamar(procSuspender, pid) }
func (sistemaReal) retomar(pid int) error   { return chamar(procRetomar, pid) }
