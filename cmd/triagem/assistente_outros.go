//go:build !windows

package main

import (
	"errors"
	"os"
	"os/exec"

	"golang.org/x/sys/unix"
)

func relancarElevado(string, []string) error {
	return errors.New("elevação automática só existe no Windows")
}

// abrirNoNavegador abre o relatório se houver sessão gráfica e o programa não
// estiver rodando como root (navegador como root é má ideia; com sudo, a
// pessoa abre o arquivo pelo caminho mostrado).
func abrirNoNavegador(arquivo string) bool {
	if os.Geteuid() == 0 || os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return false
	}
	xdg, err := exec.LookPath("xdg-open")
	if err != nil {
		return false
	}
	return exec.Command(xdg, arquivo).Start() == nil
}

// noDiscoDoSistema: fora do Windows não há um critério simples e confiável; o
// aviso geral da apresentação já recomenda mídia externa.
func noDiscoDoSistema(string) bool { return false }

// entradaInterativa diz se há alguém para responder: a entrada padrão é um
// terminal, e não um arquivo, um pipe ou o /dev/null.
func entradaInterativa() bool {
	_, err := unix.IoctlGetTermios(int(os.Stdin.Fd()), unix.TCGETS)
	return err == nil
}
