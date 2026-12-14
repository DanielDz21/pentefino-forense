package memoria

import (
	"embed"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Perfis de símbolos do kernel do Windows que acompanham o binário. Cada um
// foi extraído do PDB público daquela compilação (pentefino simbolos) e só
// entra aqui depois de conferido com uma imagem de memória de verdade; a
// lista, com a versão do Windows de cada um, está em perfis/LEIAME.md.
//
//go:embed perfis
var perfisEmbutidos embed.FS

// PerfisEmbutidos lista as identificações de kernel que o binário já conhece.
func PerfisEmbutidos() []string {
	var out []string
	es, _ := perfisEmbutidos.ReadDir("perfis")
	for _, e := range es {
		if strings.HasSuffix(e.Name(), ".json") {
			out = append(out, strings.TrimSuffix(e.Name(), ".json"))
		}
	}
	sort.Strings(out)
	return out
}

// BuscarPerfilWindows procura o perfil de um kernel: primeiro na pasta da
// equipe (se houver), depois entre os embutidos. O nome do arquivo é a
// identificação do PDB mais ".json".
func BuscarPerfilWindows(guid, pasta string) (*PerfilWindows, error) {
	if guid == "" || strings.ContainsAny(guid, `/\.`) {
		return nil, fmt.Errorf("identificação de kernel inválida: %q", guid)
	}
	var b []byte
	var err error
	if pasta != "" {
		b, err = os.ReadFile(filepath.Join(pasta, guid+".json"))
	}
	if pasta == "" || err != nil {
		if b, err = perfisEmbutidos.ReadFile("perfis/" + guid + ".json"); err != nil {
			return nil, fmt.Errorf("não há perfil de símbolos para o kernel %s", guid)
		}
	}
	pf, err := LerPerfilWindows(b)
	if err != nil {
		return nil, err
	}
	if pf.GUID != guid {
		return nil, fmt.Errorf("o perfil %s.json é de outro kernel (%s)", guid, pf.GUID)
	}
	return pf, nil
}
