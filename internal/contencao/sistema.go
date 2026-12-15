package contencao

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// sistemaReal executa de verdade. As partes que dependem do sistema
// (processos) ficam em sistema_linux.go, sistema_windows.go e
// sistema_outros.go.
type sistemaReal struct{}

func (sistemaReal) rodar(entrada, nome string, args ...string) (string, error) {
	cmd := exec.Command(nome, args...)
	if entrada != "" {
		cmd.Stdin = strings.NewReader(entrada)
	}
	var saida bytes.Buffer
	cmd.Stdout, cmd.Stderr = &saida, &saida
	if err := cmd.Run(); err != nil {
		return saida.String(), fmt.Errorf("%s: %w: %s", nome, err, strings.TrimSpace(saida.String()))
	}
	return saida.String(), nil
}

func (sistemaReal) ler(arquivo string) ([]byte, error) { return os.ReadFile(arquivo) }
func (sistemaReal) env(nome string) string             { return os.Getenv(nome) }
