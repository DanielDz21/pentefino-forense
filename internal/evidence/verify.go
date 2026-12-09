package evidence

import (
	"archive/zip"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
)

// Problem descreve uma divergência encontrada na verificação.
type Problem struct {
	File   string
	Reason string
}

// VerifyResult resume uma verificação de integridade.
type VerifyResult struct {
	Manifest *Manifest
	Checked  int
	Problems []Problem
}

// OK indica que todos os arquivos conferem com o manifesto.
func (r VerifyResult) OK() bool { return len(r.Problems) == 0 }

// Verify recalcula os hashes de uma coleta (pasta ou .zip) e compara com o manifesto.
func Verify(target string) (VerifyResult, error) {
	info, err := os.Stat(target)
	if err != nil {
		return VerifyResult{}, err
	}
	if info.IsDir() {
		return verifyFS(os.DirFS(target))
	}
	zr, err := zip.OpenReader(target)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("não é pasta nem .zip válido: %w", err)
	}
	defer zr.Close()
	// O pacote contém uma única pasta raiz com o nome da coleta.
	root := ""
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, "/"+ManifestFile) && strings.Count(f.Name, "/") == 1 {
			root = path.Dir(f.Name)
			break
		}
	}
	if root == "" {
		return VerifyResult{}, fmt.Errorf("%s não encontrado no pacote", ManifestFile)
	}
	sub, err := fs.Sub(zr, root)
	if err != nil {
		return VerifyResult{}, err
	}
	return verifyFS(sub)
}

func verifyFS(fsys fs.FS) (VerifyResult, error) {
	mf, err := fsys.Open(ManifestFile)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("abrindo %s: %w", ManifestFile, err)
	}
	m, err := ReadManifest(mf)
	mf.Close()
	if err != nil {
		return VerifyResult{}, err
	}
	res := VerifyResult{Manifest: m}
	listed := map[string]bool{}
	for _, e := range m.Entries {
		if e.File == "" || e.SHA256 == "" {
			continue
		}
		listed[e.File] = true
		res.Checked++
		f, err := fsys.Open(e.File)
		if err != nil {
			res.Problems = append(res.Problems, Problem{e.File, "ausente"})
			continue
		}
		sum, n, err := HashReader(f)
		f.Close()
		switch {
		case err != nil:
			res.Problems = append(res.Problems, Problem{e.File, "erro de leitura: " + err.Error()})
		case sum != e.SHA256:
			res.Problems = append(res.Problems, Problem{e.File, "hash divergente"})
		case n != e.Size:
			res.Problems = append(res.Problems, Problem{e.File, "tamanho divergente"})
		}
	}
	// Arquivos que não constam do manifesto também são sinal de adulteração.
	control := map[string]bool{ManifestFile: true, SumsFile: true, CustodyFile: true, LogFile: true}
	_ = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if !listed[p] && !control[p] {
			res.Problems = append(res.Problems, Problem{p, "não consta do manifesto"})
		}
		return nil
	})
	return res, nil
}
