package collector

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/DanielDz21/pentefino-forense/definicoes"
	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

// Definição de artefato como escrita nos arquivos YAML de definicoes/.
// Exatamente um entre Comando, Shell, PowerShell, Arquivos, Sombra,
// Exportar e Nativo deve ser preenchido.
type definicao struct {
	ID          string `yaml:"id"`
	Descricao   string `yaml:"descricao"`
	Categoria   string `yaml:"categoria"`
	Fase        string `yaml:"fase"`
	Perfil      string `yaml:"perfil,omitempty"`
	Admin       bool   `yaml:"admin,omitempty"`
	TempoLimite string `yaml:"tempo_limite,omitempty"`
	Saida       string `yaml:"saida,omitempty"`
	Sistema     string `yaml:"sistema,omitempty"` // só em pastas externas: restringe a um sistema
	Desativar   bool   `yaml:"desativar,omitempty"`
	MaxArquivo  int64  `yaml:"max_arquivo_mb,omitempty"` // substitui -max-arquivo para este artefato

	Comando    []string `yaml:"comando,omitempty"`
	Shell      string   `yaml:"shell,omitempty"`
	PowerShell string   `yaml:"powershell,omitempty"`
	Formato    string   `yaml:"formato,omitempty"` // "csv" converte a saída do PowerShell em CSV
	Arquivos   []string `yaml:"arquivos,omitempty"`
	Sombra     []string `yaml:"sombra,omitempty"`
	Exportar   []string `yaml:"exportar,omitempty"`
	NTFS       []string `yaml:"ntfs,omitempty"`

	OmitirEsparsoInicial bool `yaml:"omitir_esparso_inicial,omitempty"` // só com ntfs

	Nativo       string   `yaml:"nativo,omitempty"`
	Pastas       []string `yaml:"pastas,omitempty"`       // nativos varrer_pastas, bodyfile e alvos_cron
	Profundidade int      `yaml:"profundidade,omitempty"` // nativos varrer_pastas e bodyfile
}

type arquivoDefinicoes struct {
	Artefatos []definicao     `yaml:"artefatos"`
	Perfis    []PerfilCenario `yaml:"perfis"`
}

// Fonte identifica um arquivo de definições usado na coleta, para o manifesto.
type Fonte = evidence.DefinitionSource

var fases = map[string]int{
	"ram": OrdemRAM, "memoria": OrdemMemoria, "rede": OrdemRede, "sistema": OrdemSistema,
	"persistencia": OrdemPersistencia, "logs": OrdemLogs, "arquivos": OrdemArquivos,
}

// nativos são os coletores escritos em Go que uma definição pode chamar.
var nativos = map[string]func(d definicao) (FuncCollector, error){
	"host":           func(definicao) (FuncCollector, error) { return hostInfo, nil },
	"processos_proc": func(definicao) (FuncCollector, error) { return linuxProcesses, nil },
	"conexoes_proc":  func(definicao) (FuncCollector, error) { return linuxConnections, nil },
	"camadas_gravaveis": func(definicao) (FuncCollector, error) {
		return camadasGravaveis, nil
	},
	"isolamento_proc": func(definicao) (FuncCollector, error) {
		return isolamentoDosProcessos, nil
	},
	"mft":            func(definicao) (FuncCollector, error) { return copiarMFT, nil },
	"modulos_kernel": func(definicao) (FuncCollector, error) { return modulosDoKernel, nil },
	"varrer_pastas": func(d definicao) (FuncCollector, error) {
		if len(d.Pastas) == 0 || d.Profundidade <= 0 {
			return nil, fmt.Errorf("varrer_pastas exige pastas e profundidade > 0")
		}
		return scanDirs(d.Pastas, d.Profundidade), nil
	},
	"alvos_cron": func(d definicao) (FuncCollector, error) {
		if len(d.Pastas) == 0 {
			return nil, fmt.Errorf("alvos_cron exige em pastas os arquivos de agendamento a ler")
		}
		return alvosCron(d.Pastas), nil
	},
	"bodyfile": func(d definicao) (FuncCollector, error) {
		if len(d.Pastas) == 0 || d.Profundidade <= 0 {
			return nil, fmt.Errorf("bodyfile exige pastas e profundidade > 0")
		}
		return bodyfile(d.Pastas, d.Profundidade), nil
	},
}

// Nativos devolve os nomes dos coletores nativos disponíveis para as definições.
func Nativos() []string {
	var n []string
	for k := range nativos {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

func (d definicao) artefato(goos string) (Artifact, error) {
	a := Artifact{ID: d.ID, Description: d.Descricao, Category: d.Categoria, NeedsAdmin: d.Admin,
		Output: d.Saida, Paths: d.Arquivos, Shadow: d.Sombra, Export: d.Exportar,
		NTFS: d.NTFS, SkipLeadingSparse: d.OmitirEsparsoInicial}
	if d.ID == "" || d.Descricao == "" || d.Categoria == "" {
		return a, fmt.Errorf("id, descricao e categoria são obrigatórios")
	}
	if d.MaxArquivo < 0 {
		return a, fmt.Errorf("max_arquivo_mb não pode ser negativo")
	}
	a.MaxFileSize = d.MaxArquivo << 20
	ord, ok := fases[d.Fase]
	if !ok {
		return a, fmt.Errorf("fase inválida %q (use ram, memoria, rede, sistema, persistencia, logs ou arquivos)", d.Fase)
	}
	a.Order = ord
	switch d.Perfil {
	case "", "rapido":
		a.Profile = Rapido
	case "completo":
		a.Profile = Completo
	default:
		return a, fmt.Errorf("perfil inválido %q", d.Perfil)
	}
	if d.TempoLimite != "" {
		t, err := time.ParseDuration(d.TempoLimite)
		if err != nil || t <= 0 {
			return a, fmt.Errorf("tempo_limite inválido %q", d.TempoLimite)
		}
		a.Timeout = t
	}
	tipos := 0
	for _, v := range []bool{len(d.Comando) > 0, d.Shell != "", d.PowerShell != "", len(d.Arquivos) > 0,
		len(d.Sombra) > 0, len(d.Exportar) > 0, d.Nativo != "", len(d.NTFS) > 0} {
		if v {
			tipos++
		}
	}
	if tipos != 1 {
		return a, fmt.Errorf("defina exatamente um entre comando, shell, powershell, arquivos, sombra, ntfs, exportar e nativo (há %d)", tipos)
	}
	if d.OmitirEsparsoInicial && len(d.NTFS) == 0 {
		return a, fmt.Errorf("omitir_esparso_inicial só vale com ntfs")
	}
	if len(d.NTFS) > 0 && goos != "windows" {
		return a, fmt.Errorf("ntfs só vale para Windows")
	}
	if d.Formato != "" && (d.PowerShell == "" || d.Formato != "csv") {
		return a, fmt.Errorf("formato só aceita \"csv\" e só vale para powershell")
	}
	switch {
	case len(d.Comando) > 0:
		a.Cmd = d.Comando
	case d.Shell != "":
		if goos == "windows" {
			return a, fmt.Errorf("shell não existe no Windows; use powershell ou comando")
		}
		a.Cmd = []string{"sh", "-c", d.Shell}
	case d.PowerShell != "":
		if goos != "windows" {
			return a, fmt.Errorf("powershell só vale para Windows")
		}
		s := d.PowerShell
		if d.Formato == "csv" {
			s = csvOut(s)
		}
		a.Cmd = ps(s)
	case d.Nativo != "":
		mk, ok := nativos[d.Nativo]
		if !ok {
			return a, fmt.Errorf("nativo desconhecido %q (disponíveis: %s)", d.Nativo, strings.Join(Nativos(), ", "))
		}
		f, err := mk(d)
		if err != nil {
			return a, err
		}
		a.Func, a.Native = f, d.Nativo
	}
	if len(a.Paths) == 0 && len(a.Shadow) == 0 && len(a.NTFS) == 0 && a.Output == "" {
		return a, fmt.Errorf("saida é obrigatória para este tipo de coleta")
	}
	if a.Output != "" {
		c := path.Clean(a.Output)
		if path.IsAbs(c) || c == ".." || strings.HasPrefix(c, "../") || strings.Contains(a.Output, `\`) {
			return a, fmt.Errorf("saida deve ser caminho relativo com /: %q", a.Output)
		}
	}
	return a, nil
}

type carregado struct {
	art   Artifact
	fonte string
	seq   int
}

// lerArquivo interpreta um arquivo de definições, rejeitando campos desconhecidos
// (um erro de digitação não pode virar artefato que some em silêncio).
func lerArquivo(nome string, b []byte) ([]definicao, error) {
	f, err := lerArquivoCompleto(nome, b)
	return f.Artefatos, err
}

func lerArquivoCompleto(nome string, b []byte) (arquivoDefinicoes, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var f arquivoDefinicoes
	if err := dec.Decode(&f); err != nil {
		return f, fmt.Errorf("%s: %w", nome, err)
	}
	return f, nil
}

func soma(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Carregar monta a lista de artefatos do sistema goos a partir das definições
// embutidas no binário e, se extra != "", de uma pasta externa. Na pasta externa
// valem os arquivos *.yaml da raiz e da subpasta com o nome do sistema; um
// artefato com o mesmo id substitui o embutido e "desativar: true" o remove.
// Devolve também a lista de arquivos usados, com hash, para o manifesto.
func Carregar(goos, extra string) ([]Artifact, []Fonte, error) {
	var (
		lista  []carregado
		fontes []Fonte
		pos    = map[string]int{}
		seq    int
	)
	add := func(nome string, b []byte, externa bool) error {
		defs, err := lerArquivo(nome, b)
		if err != nil {
			return err
		}
		fontes = append(fontes, Fonte{Arquivo: nome, SHA256: soma(b), Externa: externa})
		for _, d := range defs {
			if d.Sistema != "" && d.Sistema != goos {
				continue
			}
			if !externa && d.Sistema != "" {
				return fmt.Errorf("%s/%s: sistema só vale em pastas externas", nome, d.ID)
			}
			if i, ok := pos[d.ID]; ok {
				if !externa {
					return fmt.Errorf("%s: id duplicado %s", nome, d.ID)
				}
				if d.Desativar {
					lista[i].fonte = "" // marcado para remoção
					continue
				}
			} else if d.Desativar {
				return fmt.Errorf("%s: desativar %s, mas esse artefato não existe em %s (restrinja com \"sistema:\" ou use a subpasta %s/)", nome, d.ID, goos, goos)
			}
			a, err := d.artefato(goos)
			if err != nil {
				return fmt.Errorf("%s/%s: %w", nome, d.ID, err)
			}
			if i, ok := pos[d.ID]; ok {
				lista[i] = carregado{art: a, fonte: nome, seq: lista[i].seq}
				continue
			}
			seq++
			pos[d.ID] = len(lista)
			lista = append(lista, carregado{art: a, fonte: nome, seq: seq})
		}
		return nil
	}

	emb, err := fs.Glob(definicoes.FS, goos+"/*.yaml")
	if err != nil {
		return nil, nil, err
	}
	if len(emb) == 0 {
		return nil, nil, fmt.Errorf("sistema %s não suportado", goos)
	}
	sort.Strings(emb)
	for _, n := range emb {
		b, err := definicoes.FS.ReadFile(n)
		if err != nil {
			return nil, nil, err
		}
		if err := add("embutido:"+n, b, false); err != nil {
			return nil, nil, err
		}
	}
	if extra != "" {
		var arqs []string
		for _, pad := range []string{"*.yaml", "*.yml", goos + "/*.yaml", goos + "/*.yml"} {
			m, _ := filepath.Glob(filepath.Join(extra, pad))
			arqs = append(arqs, m...)
		}
		if len(arqs) == 0 {
			return nil, nil, fmt.Errorf("nenhum arquivo .yaml em %s", extra)
		}
		sort.Strings(arqs)
		for _, n := range arqs {
			b, err := os.ReadFile(n)
			if err != nil {
				return nil, nil, err
			}
			if err := add(n, b, true); err != nil {
				return nil, nil, err
			}
		}
	}

	var out []Artifact
	outs := map[string]string{}
	sort.SliceStable(lista, func(i, j int) bool { return lista[i].seq < lista[j].seq })
	for _, c := range lista {
		if c.fonte == "" {
			continue
		}
		if c.art.Output != "" {
			if outro, ok := outs[c.art.Output]; ok {
				return nil, nil, fmt.Errorf("%s e %s gravam na mesma saida %s", outro, c.art.ID, c.art.Output)
			}
			outs[c.art.Output] = c.art.ID
		}
		out = append(out, c.art)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Order < out[j].Order })
	return out, fontes, nil
}

// ForOS devolve os artefatos embutidos do sistema, ordenados por volatilidade,
// ou nil se o sistema não é suportado. As definições embutidas são validadas
// nos testes; um erro aqui é defeito de build.
func ForOS(goos string) []Artifact {
	arts, _, err := Carregar(goos, "")
	if err != nil {
		if strings.Contains(err.Error(), "não suportado") {
			return nil
		}
		panic(err)
	}
	return arts
}

// ExportarDefinicoes copia as definições embutidas para dir, mantendo as
// subpastas por sistema. Não sobrescreve arquivos existentes.
func ExportarDefinicoes(dir string) (int, error) {
	n := 0
	err := fs.WalkDir(definicoes.FS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yaml") {
			return err
		}
		b, err := definicoes.FS.ReadFile(p)
		if err != nil {
			return err
		}
		dst := filepath.Join(dir, "embutidas", filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		if _, err := f.Write(b); err != nil {
			f.Close()
			return err
		}
		n++
		return f.Close()
	})
	return n, err
}
