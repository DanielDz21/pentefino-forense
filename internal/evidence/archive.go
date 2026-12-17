package evidence

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Empacotador grava o pacote .zip da coleta, um arquivo por vez. Serve aos
// dois caminhos: empacotar a pasta pronta (Zip) e gravar os artefatos direto
// no pacote, sem passar pela pasta (coletar -direto-no-zip).
type Empacotador struct {
	caminho string
	base    string
	f       *os.File
	hw      *HashingWriter
	zw      *zip.Writer
	nomes   map[string]bool
	aberta  bool
}

// NovoEmpacotador cria <dir>.zip, que não pode existir. Os nomes dentro do
// pacote começam pelo nome da pasta, como no pacote feito da pasta pronta.
func NovoEmpacotador(dir string) (*Empacotador, error) {
	dir = strings.TrimRight(dir, `/\`)
	caminho := dir + ".zip"
	f, err := os.OpenFile(caminho, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	hw := NewHashingWriter(f)
	return &Empacotador{caminho: caminho, base: filepath.Base(dir), f: f, hw: hw, zw: zip.NewWriter(hw), nomes: map[string]bool{}}, nil
}

// Caminho devolve o caminho do pacote.
func (p *Empacotador) Caminho() string { return p.caminho }

type entradaDoPacote struct {
	io.Writer
	p *Empacotador
}

func (e entradaDoPacote) Close() error {
	e.p.aberta = false
	return nil
}

func (p *Empacotador) abrir(hdr *zip.FileHeader, rel string) (io.WriteCloser, error) {
	if p.aberta {
		return nil, errors.New("pacote: há outro arquivo sendo gravado")
	}
	rel = filepath.ToSlash(rel)
	chave := strings.ToLower(rel)
	if p.nomes[chave] {
		return nil, fmt.Errorf("%s: %w", rel, os.ErrExist)
	}
	hdr.Name = p.base + "/" + rel
	hdr.Method = zip.Deflate
	w, err := p.zw.CreateHeader(hdr)
	if err != nil {
		return nil, err
	}
	p.nomes[chave] = true
	p.aberta = true
	return entradaDoPacote{w, p}, nil
}

// Criar abre o arquivo rel dentro do pacote. Só um fica aberto por vez; o
// mesmo nome não entra duas vezes (sem distinguir maiúsculas, como numa pasta
// do Windows).
func (p *Empacotador) Criar(rel string, modificado time.Time) (io.WriteCloser, error) {
	hdr := &zip.FileHeader{Modified: modificado}
	hdr.SetMode(0o640)
	return p.abrir(hdr, rel)
}

// Tem diz se o arquivo rel já está no pacote.
func (p *Empacotador) Tem(rel string) bool {
	return p.nomes[strings.ToLower(filepath.ToSlash(rel))]
}

// AcrescentarArquivo copia um arquivo do disco para o pacote com o nome rel.
func (p *Empacotador) AcrescentarArquivo(caminho, rel string) error {
	info, err := os.Stat(caminho)
	if err != nil {
		return err
	}
	hdr, err := zip.FileInfoHeader(info)
	if err != nil {
		return err
	}
	src, err := os.Open(caminho)
	if err != nil {
		return err
	}
	defer src.Close()
	w, err := p.abrir(hdr, rel)
	if err != nil {
		return err
	}
	defer w.Close()
	_, err = io.Copy(w, src)
	return err
}

// AcrescentarPasta copia para o pacote todos os arquivos da pasta que ainda
// não estão nele.
func (p *Empacotador) AcrescentarPasta(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if p.Tem(rel) {
			return nil
		}
		return p.AcrescentarArquivo(path, rel)
	})
}

// Abandonar fecha o arquivo do pacote sem terminá-lo (depois de um erro).
func (p *Empacotador) Abandonar() {
	_ = p.zw.Close()
	_ = p.f.Close()
}

// Fechar termina o pacote e grava <pacote>.sha256. Devolve o SHA-256 dele.
func (p *Empacotador) Fechar() (string, error) {
	if err := p.zw.Close(); err != nil {
		p.f.Close()
		return "", err
	}
	if err := p.f.Close(); err != nil {
		return "", err
	}
	sum := p.hw.Sum()
	side := fmt.Sprintf("%s  %s\n", sum, filepath.Base(p.caminho))
	return sum, os.WriteFile(p.caminho+".sha256", []byte(side), 0o640)
}

// Zip empacota o diretório da coleta em <dir>.zip e grava <dir>.zip.sha256.
// Devolve o caminho do pacote e seu SHA-256.
func Zip(dir string) (string, string, error) {
	p, err := NovoEmpacotador(dir)
	if err != nil {
		return "", "", err
	}
	if err := p.AcrescentarPasta(dir); err != nil {
		p.Abandonar()
		return p.caminho, "", err
	}
	sum, err := p.Fechar()
	return p.caminho, sum, err
}
