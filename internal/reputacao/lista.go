// Pacote reputacao trata de hashes conhecidos: listas locais (um SHA-256 por
// linha) e consulta opcional a serviços de reputação, sempre só com o hash,
// nunca com o arquivo.
package reputacao

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// EhSHA256 diz se o texto é um SHA-256 em hexadecimal.
func EhSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// CarregarLista lê uma lista de SHA-256 de um arquivo ou de todos os arquivos
// .txt de uma pasta. Uma linha por hash; o que vier depois do hash (nome do
// arquivo, como no sha256sum, ou comentário com #) é ignorado. Linha que não
// começa com um SHA-256 é erro: lista de hashes errada não pode passar calada.
func CarregarLista(caminho string) (map[string]bool, error) {
	info, err := os.Stat(caminho)
	if err != nil {
		return nil, err
	}
	arquivos := []string{caminho}
	if info.IsDir() {
		arquivos, _ = filepath.Glob(filepath.Join(caminho, "*.txt"))
		sort.Strings(arquivos)
		if len(arquivos) == 0 {
			return nil, fmt.Errorf("nenhum arquivo .txt em %s", caminho)
		}
	}
	lista := map[string]bool{}
	for _, arq := range arquivos {
		f, err := os.Open(arq)
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		n := 0
		for sc.Scan() {
			n++
			l := strings.TrimSpace(sc.Text())
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			h := strings.Fields(l)[0]
			if !EhSHA256(h) {
				f.Close()
				return nil, fmt.Errorf("%s, linha %d: esperado um SHA-256 (64 dígitos hexadecimais) no começo da linha", arq, n)
			}
			lista[strings.ToLower(h)] = true
		}
		err = sc.Err()
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", arq, err)
		}
	}
	return lista, nil
}
