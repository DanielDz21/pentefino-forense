// Package analysis lê uma coleta do pentefino-forense e produz achados,
// comparação com a linha de base, linha do tempo e relatórios.
package analysis

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

// Coleta dá acesso de leitura a uma coleta (pasta ou .zip).
type Coleta struct {
	Caminho  string
	Manifest *evidence.Manifest
	fsys     fs.FS
	closer   io.Closer
	cache    map[string][]map[string]string
}

// Abrir carrega a coleta e o manifesto.
func Abrir(p string) (*Coleta, error) {
	info, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	c := &Coleta{Caminho: p, cache: map[string][]map[string]string{}}
	if info.IsDir() {
		c.fsys = os.DirFS(p)
	} else {
		zr, err := zip.OpenReader(p)
		if err != nil {
			return nil, fmt.Errorf("não é pasta nem .zip válido: %w", err)
		}
		root := ""
		for _, f := range zr.File {
			if strings.HasSuffix(f.Name, "/"+evidence.ManifestFile) && strings.Count(f.Name, "/") == 1 {
				root = path.Dir(f.Name)
				break
			}
		}
		if root == "" {
			zr.Close()
			return nil, fmt.Errorf("%s não encontrado no pacote", evidence.ManifestFile)
		}
		sub, _ := fs.Sub(zr, root)
		c.fsys, c.closer = sub, zr
	}
	f, err := c.fsys.Open(evidence.ManifestFile)
	if err != nil {
		c.Fechar()
		return nil, fmt.Errorf("abrindo %s: %w", evidence.ManifestFile, err)
	}
	defer f.Close()
	if c.Manifest, err = evidence.ReadManifest(f); err != nil {
		c.Fechar()
		return nil, err
	}
	return c, nil
}

// Fechar libera o .zip, se houver.
func (c *Coleta) Fechar() {
	if c.closer != nil {
		c.closer.Close()
	}
}

// SO devolve "windows" ou "linux".
func (c *Coleta) SO() string { return c.Manifest.OS }

// Ler devolve o conteúdo de um arquivo da coleta (vazio se não existir).
func (c *Coleta) Ler(nome string) []byte {
	b, err := fs.ReadFile(c.fsys, nome)
	if err != nil {
		return nil
	}
	// Remove BOM UTF-8 (comum nas saídas do PowerShell).
	return bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
}

// Texto devolve o conteúdo como string.
func (c *Coleta) Texto(nome string) string { return string(c.Ler(nome)) }

// Existe informa se o arquivo está na coleta.
func (c *Coleta) Existe(nome string) bool {
	_, err := fs.Stat(c.fsys, nome)
	return err == nil
}

// Arquivos devolve os arquivos do manifesto cujo caminho casa com o padrão
// (path.Match). Em coleta de Windows a comparação não distingue maiúsculas: a
// pasta do sistema vem como C:\Windows numa máquina e C:\WINDOWS em outra.
func (c *Coleta) Arquivos(padrao string) []string {
	var out []string
	semCaixa := c.Manifest.OS == "windows"
	if semCaixa {
		padrao = strings.ToLower(padrao)
	}
	for _, e := range c.Manifest.Entries {
		if e.File == "" {
			continue
		}
		nome := e.File
		if semCaixa {
			nome = strings.ToLower(nome)
		}
		if ok, _ := path.Match(padrao, nome); ok {
			out = append(out, e.File)
		}
	}
	sort.Strings(out)
	return out
}

// CSV lê um arquivo CSV com cabeçalho como lista de mapas (cabeçalho → valor).
func (c *Coleta) CSV(nome string) []map[string]string {
	if v, ok := c.cache[nome]; ok {
		return v
	}
	b := c.Ler(nome)
	var rows []map[string]string
	if len(b) > 0 {
		r := csv.NewReader(bytes.NewReader(b))
		r.FieldsPerRecord = -1
		r.LazyQuotes = true
		recs, _ := r.ReadAll()
		if len(recs) > 1 {
			hdr := recs[0]
			for _, rec := range recs[1:] {
				m := make(map[string]string, len(hdr))
				for i, h := range hdr {
					if i < len(rec) {
						m[h] = rec[i]
					}
				}
				rows = append(rows, m)
			}
		}
	}
	c.cache[nome] = rows
	return rows
}

// Linhas devolve as linhas de um arquivo texto.
func (c *Coleta) Linhas(nome string) []string {
	t := strings.ReplaceAll(c.Texto(nome), "\r\n", "\n")
	if t == "" {
		return nil
	}
	return strings.Split(t, "\n")
}

// Entrada devolve a entrada do manifesto de um arquivo.
func (c *Coleta) Entrada(arquivo string) (evidence.Entry, bool) {
	for _, e := range c.Manifest.Entries {
		if e.File == arquivo {
			return e, true
		}
	}
	return evidence.Entry{}, false
}

// AbrirAleatorio abre um arquivo da coleta para leitura com deslocamento
// (necessário para EVTX e registro). Arquivos dentro de .zip são copiados
// para um temporário, apagado ao chamar a função de fechamento.
func (c *Coleta) AbrirAleatorio(nome string) (io.ReaderAt, int64, func(), error) {
	f, err := c.fsys.Open(nome)
	if err != nil {
		return nil, 0, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, nil, err
	}
	if ra, ok := f.(io.ReaderAt); ok {
		return ra, st.Size(), func() { f.Close() }, nil
	}
	defer f.Close()
	tmp, err := os.CreateTemp("", "pentefino-*.tmp")
	if err != nil {
		return nil, 0, nil, err
	}
	fim := func() { tmp.Close(); os.Remove(tmp.Name()) }
	n, err := io.Copy(tmp, f)
	if err != nil {
		fim()
		return nil, 0, nil, err
	}
	return tmp, n, fim, nil
}

// AbrirFluxo abre um arquivo da coleta para leitura em sequência, sem
// carregá-lo na memória (necessário para $MFT e $UsnJrnl, que passam de 1 GB).
func (c *Coleta) AbrirFluxo(nome string) (io.ReadCloser, error) {
	return c.fsys.Open(nome)
}
