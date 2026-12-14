package sigma

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/evtx"
)

// Pacote embutido: seleção de regras do SigmaHQ (Detection Rule License 1.1),
// gerado por gerar_pacote.go. Veja regras/LEIAME.md.
//
//go:embed regras/sigmahq.zip
var pacoteSigmaHQ []byte

// Recusa registra uma regra que não pôde ser carregada e o motivo.
type Recusa struct {
	Arquivo string
	Motivo  string
}

// Conjunto é um grupo de regras indexado por canal para avaliação rápida.
type Conjunto struct {
	Regras    []*Regra
	Recusadas []Recusa
	Versao    string // identificação do pacote (ex.: commit do SigmaHQ)

	porCanal map[string][]*Regra
	globais  []*Regra
}

// Adicionar compila e inclui uma regra; erros viram Recusa.
func (c *Conjunto) Adicionar(dados []byte, arquivo string) {
	r, err := Compilar(dados, arquivo)
	if err != nil {
		c.Recusadas = append(c.Recusadas, Recusa{arquivo, err.Error()})
		return
	}
	c.Regras = append(c.Regras, r)
	c.porCanal = nil
}

func (c *Conjunto) indexar() {
	c.porCanal = map[string][]*Regra{}
	c.globais = nil
	for _, r := range c.Regras {
		if len(r.fontes) == 0 {
			c.globais = append(c.globais, r)
		}
		for k := range r.fontes {
			c.porCanal[k] = append(c.porCanal[k], r)
		}
	}
}

// Avaliar chama fn para cada regra que casa com o registro.
func (c *Conjunto) Avaliar(ev *Registro, fn func(*Regra)) {
	if c.porCanal == nil {
		c.indexar()
	}
	if ev.canalMin == "" {
		ev.canalMin = strings.ToLower(ev.Canal)
	}
	testar := func(r *Regra) {
		if ids := r.fontes[ev.canalMin]; len(ids) > 0 {
			achou := false
			for _, id := range ids {
				if id == ev.EventID {
					achou = true
					break
				}
			}
			if !achou {
				return
			}
		}
		if r.cond.avaliar(r, ev) {
			fn(r)
		}
	}
	for _, r := range c.porCanal[ev.canalMin] {
		testar(r)
	}
	for _, r := range c.globais {
		testar(r)
	}
}

// Embutido carrega o pacote de regras que acompanha a ferramenta.
func Embutido() (*Conjunto, error) {
	return deZip(pacoteSigmaHQ)
}

func deZip(b []byte) (*Conjunto, error) {
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, err
	}
	c := &Conjunto{}
	for _, f := range z.File {
		if f.Name == "VERSAO" {
			if v, err := lerZip(f); err == nil {
				c.Versao = strings.TrimSpace(string(v))
			}
			continue
		}
		if !strings.HasSuffix(f.Name, ".yml") {
			continue
		}
		d, err := lerZip(f)
		if err != nil {
			return nil, err
		}
		c.Adicionar(d, f.Name)
	}
	return c, nil
}

func lerZip(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, 4<<20))
}

// CarregarDiretorio acrescenta as regras .yml/.yaml de um diretório (recursivo).
func (c *Conjunto) CarregarDiretorio(dir string) error {
	n := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		ext := strings.ToLower(filepath.Ext(p))
		if d.IsDir() || (ext != ".yml" && ext != ".yaml") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		n++
		c.Adicionar(b, p)
		return nil
	})
	if err == nil && n == 0 {
		return errors.New("nenhuma regra .yml encontrada em " + dir)
	}
	return err
}

// Resumo descreve quantas regras foram carregadas e recusadas.
func (c *Conjunto) Resumo() string {
	motivos := map[string]int{}
	for _, r := range c.Recusadas {
		m := r.Motivo
		if i := strings.Index(m, ": "); i >= 0 {
			m = m[i+2:]
		}
		motivos[m]++
	}
	type kv struct {
		k string
		v int
	}
	var l []kv
	for k, v := range motivos {
		l = append(l, kv{k, v})
	}
	sort.Slice(l, func(i, j int) bool { return l[i].v > l[j].v || l[i].v == l[j].v && l[i].k < l[j].k })
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d regras carregadas, %d recusadas", len(c.Regras), len(c.Recusadas))
	for i, x := range l {
		if i == 5 {
			break
		}
		fmt.Fprintf(&sb, "\n  %4d  %s", x.v, x.k)
	}
	return sb.String()
}

// niveis do processo de 4688: rótulo obrigatório -> nome usado nas regras.
var rotulosIntegridade = map[string]string{
	"S-1-16-0": "Untrusted", "S-1-16-4096": "Low", "S-1-16-8192": "Medium",
	"S-1-16-8448": "Medium", "S-1-16-12288": "High", "S-1-16-16384": "System",
}

// DeEvento prepara um evento EVTX para avaliação, com os campos de sistema
// e a tradução do 4688 (Security) para os nomes do Sysmon usados no Sigma.
func DeEvento(e *evtx.Evento) *Registro {
	c := make(map[string]string, len(e.Dados)+8)
	for k, v := range e.Dados {
		c[k] = v
	}
	c["EventID"] = fmt.Sprint(e.EventID)
	c["Channel"] = e.Canal
	c["Provider_Name"] = e.Provedor
	c["Computer"] = e.Computador
	c["Level"] = fmt.Sprint(e.Nivel)
	if e.EventID == 4688 && strings.EqualFold(e.Canal, "Security") {
		if v, ok := c["NewProcessName"]; ok {
			c["Image"] = v
		}
		if v, ok := c["ParentProcessName"]; ok {
			c["ParentImage"] = v
		}
		if v, ok := c["MandatoryLabel"]; ok {
			if n, ok := rotulosIntegridade[strings.ToUpper(v)]; ok {
				c["IntegrityLevel"] = n
			}
		}
		if u, ok := c["SubjectUserName"]; ok {
			c["User"] = c["SubjectDomainName"] + `\` + u
		}
	}
	return &Registro{Canal: e.Canal, EventID: e.EventID, Campos: c}
}
