//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// relancarElevado abre o programa de novo com privilégio de administrador,
// pela confirmação do UAC. Devolve erro se a pessoa recusar.
func relancarElevado(exe string, args []string) error {
	citados := make([]string, len(args))
	for i, a := range args {
		citados[i] = syscall.EscapeArg(a)
	}
	verbo, _ := windows.UTF16PtrFromString("runas")
	arq, _ := windows.UTF16PtrFromString(exe)
	par, _ := windows.UTF16PtrFromString(strings.Join(citados, " "))
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	return windows.ShellExecute(0, verbo, arq, par, dir, windows.SW_SHOWNORMAL)
}

// abrirNoNavegador abre o arquivo no programa padrão do usuário.
func abrirNoNavegador(arquivo string) bool {
	rundll := filepath.Join(os.Getenv("SystemRoot"), "System32", "rundll32.exe")
	return exec.Command(rundll, "url.dll,FileProtocolHandler", arquivo).Start() == nil
}

// noDiscoDoSistema diz se a pasta fica no volume do Windows.
func noDiscoDoSistema(pasta string) bool {
	sis := os.Getenv("SystemDrive")
	return sis != "" && strings.EqualFold(filepath.VolumeName(pasta), sis)
}

// entradaInterativa diz se há alguém para responder: a entrada padrão é um
// console de verdade, e não um arquivo, um pipe ou o dispositivo nulo.
func entradaInterativa() bool {
	var modo uint32
	return windows.GetConsoleMode(windows.Handle(os.Stdin.Fd()), &modo) == nil
}
