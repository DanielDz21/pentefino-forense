//go:build linux

package contencao

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// estado lê /proc/<pid>/stat: nome, pai e instante de início (em tiques desde
// o boot), que distingue o processo de outro que venha a usar o mesmo número.
func estado(pid int) (nome string, pai int, inicio string, err error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", 0, "", fmt.Errorf("não existe")
	}
	s := string(b)
	a, f := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if a < 0 || f < a {
		return "", 0, "", fmt.Errorf("/proc/%d/stat ilegível", pid)
	}
	c := strings.Fields(s[f+1:])
	if len(c) < 20 {
		return "", 0, "", fmt.Errorf("/proc/%d/stat ilegível", pid)
	}
	pai, _ = strconv.Atoi(c[1])
	return s[a+1 : f], pai, c[19], nil
}

func (sistemaReal) processo(pid int) (string, string, error) {
	nome, _, inicio, err := estado(pid)
	return inicio, nome, err
}

func (sistemaReal) ancestrais() map[int]bool {
	m := map[int]bool{}
	for pid := os.Getpid(); pid > 1 && !m[pid]; {
		m[pid] = true
		_, pai, _, err := estado(pid)
		if err != nil {
			break
		}
		pid = pai
	}
	return m
}

func (sistemaReal) suspender(pid int) error { return syscall.Kill(pid, syscall.SIGSTOP) }
func (sistemaReal) retomar(pid int) error   { return syscall.Kill(pid, syscall.SIGCONT) }
