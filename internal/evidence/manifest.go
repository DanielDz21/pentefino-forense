// Package evidence cuida da integridade da coleta: manifesto de hashes,
// registro de cadeia de custódia, empacotamento e verificação posterior.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Status de cada artefato no manifesto.
const (
	StatusOK           = "ok"
	StatusParcial      = "parcial"      // produziu saída, mas com erro ou código de saída != 0
	StatusFalha        = "falha"        // não produziu saída utilizável
	StatusIndisponivel = "indisponivel" // ferramenta ou caminho inexistente no sistema
	StatusIgnorado     = "ignorado"     // pulado por perfil, privilégio ou limite de tamanho
)

// Entry descreve um arquivo de evidência gerado pela coleta.
type Entry struct {
	ArtifactID  string    `json:"artefato"`
	Category    string    `json:"categoria"`
	Order       int       `json:"ordem_volatilidade"`
	File        string    `json:"arquivo,omitempty"` // caminho relativo dentro da coleta (separador /)
	Source      string    `json:"origem,omitempty"`  // arquivo original ou comando executado
	SHA256      string    `json:"sha256,omitempty"`
	Size        int64     `json:"tamanho_bytes"`
	SourceMTime time.Time `json:"origem_mtime,omitempty"`
	Started     time.Time `json:"inicio_utc"`
	Finished    time.Time `json:"fim_utc"`
	ExitCode    *int      `json:"codigo_saida,omitempty"`
	Status      string    `json:"status"`
	Error       string    `json:"erro,omitempty"`
}

// DefinitionSource identifica um arquivo de definições de artefatos.
type DefinitionSource struct {
	Arquivo string `json:"arquivo"`
	SHA256  string `json:"sha256"`
	Externa bool   `json:"externa"`
}

// Manifest é o registro completo de uma coleta.
type Manifest struct {
	Tool       string `json:"ferramenta"`
	Version    string `json:"versao"`
	ToolSHA256 string `json:"sha256_ferramenta"`
	CaseID     string `json:"caso"`
	Examiner   string `json:"responsavel"`
	Notes      string `json:"observacoes,omitempty"`
	Hostname   string `json:"hostname"`
	OS         string `json:"sistema_operacional"`
	Arch       string `json:"arquitetura"`
	RunAsUser  string `json:"usuario_execucao"`
	Privileged bool   `json:"privilegiado"`
	Profile    string `json:"perfil"`
	// ProfileDescription e ProfileQuestions vêm dos perfis por cenário: dizem
	// para que a coleta foi feita e a quais perguntas ela deve responder.
	ProfileDescription string   `json:"perfil_descricao,omitempty"`
	ProfileQuestions   []string `json:"perfil_perguntas,omitempty"`
	// DisparadoPor identifica quem iniciou a coleta à distância (pentefino remoto).
	DisparadoPor string `json:"disparado_por,omitempty"`
	// DiscoMontado é a pasta onde o disco coletado estava montado (coletar
	// -raiz): a coleta não é da máquina que rodou a ferramenta, registrada em
	// MaquinaDaColeta.
	DiscoMontado    string    `json:"disco_montado,omitempty"`
	MaquinaDaColeta string    `json:"maquina_da_coleta,omitempty"`
	LocalTZ         string    `json:"fuso_local"`
	Started         time.Time `json:"inicio_utc"`
	Finished        time.Time `json:"fim_utc"`
	Entries         []Entry   `json:"artefatos"`
	// Definicoes lista os arquivos de definição de artefatos usados, com hash,
	// para que outro examinador saiba exatamente o que foi mandado coletar.
	Definicoes []DefinitionSource `json:"definicoes,omitempty"`

	mu sync.Mutex
}

// Add registra uma entrada de forma segura para uso concorrente.
func (m *Manifest) Add(e Entry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Entries = append(m.Entries, e)
}

// Sorted devolve as entradas ordenadas por ordem de volatilidade e horário.
func (m *Manifest) Sorted() []Entry {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := append([]Entry(nil), m.Entries...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Order != out[j].Order {
			return out[i].Order < out[j].Order
		}
		return out[i].Started.Before(out[j].Started)
	})
	return out
}

// Counts devolve a contagem de entradas por status.
func (m *Manifest) Counts() map[string]int {
	c := map[string]int{}
	for _, e := range m.Sorted() {
		c[e.Status]++
	}
	return c
}

// ManifestFile, SumsFile e CustodyFile são os nomes fixos dos arquivos de controle.
const (
	ManifestFile = "manifesto.json"
	SumsFile     = "SHA256SUMS"
	CustodyFile  = "cadeia_de_custodia.txt"
	LogFile      = "coleta.log"
)

// Write grava manifesto.json e SHA256SUMS (compatível com `sha256sum -c`).
func (m *Manifest) Write(dir string) error {
	m.Entries = m.Sorted()
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, ManifestFile), b, 0o640); err != nil {
		return err
	}
	var sb strings.Builder
	for _, e := range m.Entries {
		if e.File != "" && e.SHA256 != "" {
			fmt.Fprintf(&sb, "%s  %s\n", e.SHA256, e.File)
		}
	}
	return os.WriteFile(filepath.Join(dir, SumsFile), []byte(sb.String()), 0o640)
}

// ReadManifest carrega um manifesto a partir de um leitor.
func ReadManifest(r io.Reader) (*Manifest, error) {
	var m Manifest
	if err := json.NewDecoder(r).Decode(&m); err != nil {
		return nil, fmt.Errorf("manifesto inválido: %w", err)
	}
	return &m, nil
}

// HashingWriter calcula SHA-256 enquanto grava, evitando reler a evidência.
type HashingWriter struct {
	w io.Writer
	h hashState
	n int64
}

type hashState interface {
	io.Writer
	Sum([]byte) []byte
}

// NewHashingWriter envolve w.
func NewHashingWriter(w io.Writer) *HashingWriter {
	return &HashingWriter{w: w, h: sha256.New()}
}

func (hw *HashingWriter) Write(p []byte) (int, error) {
	n, err := hw.w.Write(p)
	hw.h.Write(p[:n])
	hw.n += int64(n)
	return n, err
}

// Sum devolve o SHA-256 em hexadecimal.
func (hw *HashingWriter) Sum() string { return hex.EncodeToString(hw.h.Sum(nil)) }

// Size devolve o total de bytes gravados.
func (hw *HashingWriter) Size() int64 { return hw.n }

// HashFile calcula o SHA-256 de um arquivo.
func HashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	return HashReader(f)
}

// HashReader calcula o SHA-256 de um leitor.
func HashReader(r io.Reader) (string, int64, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return "", n, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
