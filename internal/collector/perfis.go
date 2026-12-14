package collector

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/DanielDz21/pentefino-forense/definicoes"
)

// PerfilCenario é um perfil de coleta voltado a um tipo de incidente: escolhe
// os artefatos pelo que se quer responder, e não pelo tempo de coleta.
type PerfilCenario struct {
	ID         string              `yaml:"id" json:"id"`
	Descricao  string              `yaml:"descricao" json:"descricao"`
	Perguntas  []string            `yaml:"perguntas" json:"perguntas"`
	Categorias []string            `yaml:"categorias,omitempty" json:"categorias,omitempty"`
	Incluir    []string            `yaml:"incluir,omitempty" json:"incluir,omitempty"`
	Excluir    []string            `yaml:"excluir,omitempty" json:"excluir,omitempty"`
	Cenarios   map[string][]string `yaml:"cenarios,omitempty" json:"cenarios,omitempty"`
	Fonte      string              `yaml:"-" json:"fonte"`
}

// Seleciona diz se o artefato faz parte do perfil.
func (p *PerfilCenario) Seleciona(a Artifact) bool {
	casa := func(padroes []string) bool {
		for _, pad := range padroes {
			if ok, _ := path.Match(pad, a.ID); ok {
				return true
			}
		}
		return false
	}
	if casa(p.Excluir) {
		return false
	}
	for _, c := range p.Categorias {
		if c == a.Category {
			return true
		}
	}
	return casa(p.Incluir)
}

func (p *PerfilCenario) validar() error {
	if p.ID == "" || p.Descricao == "" {
		return fmt.Errorf("id e descricao são obrigatórios")
	}
	if p.ID == "rapido" || p.ID == "completo" || strings.ContainsAny(p.ID, " /\\|") {
		return fmt.Errorf("id de perfil inválido %q", p.ID)
	}
	if len(p.Perguntas) == 0 {
		return fmt.Errorf("o perfil precisa dizer a quais perguntas responde")
	}
	if len(p.Categorias) == 0 && len(p.Incluir) == 0 {
		return fmt.Errorf("defina categorias e/ou incluir")
	}
	for _, pad := range append(append([]string{}, p.Incluir...), p.Excluir...) {
		if _, err := path.Match(pad, ""); err != nil {
			return fmt.Errorf("padrão inválido %q", pad)
		}
	}
	for so := range p.Cenarios {
		if so != "windows" && so != "linux" {
			return fmt.Errorf("cenarios: sistema desconhecido %q", so)
		}
	}
	return nil
}

// CarregarPerfis devolve os perfis por cenário embutidos e, se extra != "",
// os dos arquivos *.yaml da raiz dessa pasta que tenham a chave "perfis". Um
// perfil externo com o mesmo id substitui o embutido.
func CarregarPerfis(extra string) ([]PerfilCenario, error) {
	var out []PerfilCenario
	pos := map[string]int{}
	add := func(nome string, b []byte) error {
		f, err := lerArquivoCompleto(nome, b)
		if err != nil {
			return err
		}
		for _, p := range f.Perfis {
			if err := p.validar(); err != nil {
				return fmt.Errorf("%s: perfil %s: %w", nome, p.ID, err)
			}
			p.Fonte = nome
			if i, ok := pos[p.ID]; ok {
				if strings.HasPrefix(nome, "embutido:") {
					return fmt.Errorf("%s: perfil duplicado %s", nome, p.ID)
				}
				out[i] = p
				continue
			}
			pos[p.ID] = len(out)
			out = append(out, p)
		}
		return nil
	}
	b, err := definicoes.FS.ReadFile("perfis.yaml")
	if err != nil {
		return nil, err
	}
	if err := add("embutido:perfis.yaml", b); err != nil {
		return nil, err
	}
	if extra != "" {
		var arqs []string
		for _, pad := range []string{"*.yaml", "*.yml"} {
			m, _ := filepath.Glob(filepath.Join(extra, pad))
			arqs = append(arqs, m...)
		}
		sort.Strings(arqs)
		for _, n := range arqs {
			b, err := os.ReadFile(n)
			if err != nil {
				return nil, err
			}
			if err := add(n, b); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// AcharPerfil procura o perfil por cenário com o id dado.
func AcharPerfil(perfis []PerfilCenario, id string) (*PerfilCenario, bool) {
	for i := range perfis {
		if strings.EqualFold(perfis[i].ID, id) {
			return &perfis[i], true
		}
	}
	return nil, false
}
