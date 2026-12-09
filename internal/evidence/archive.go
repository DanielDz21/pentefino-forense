package evidence

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Zip empacota o diretório da coleta em <dir>.zip e grava <dir>.zip.sha256.
// Devolve o caminho do pacote e seu SHA-256.
func Zip(dir string) (string, string, error) {
	zipPath := strings.TrimRight(dir, `/\`) + ".zip"
	f, err := os.OpenFile(zipPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return "", "", err
	}
	hw := NewHashingWriter(f)
	zw := zip.NewWriter(hw)
	base := filepath.Base(dir)

	walkErr := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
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
		hdr, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		hdr.Name = base + "/" + filepath.ToSlash(rel)
		hdr.Method = zip.Deflate
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		src, err := os.Open(path)
		if err != nil {
			return err
		}
		defer src.Close()
		_, err = io.Copy(w, src)
		return err
	})
	if walkErr != nil {
		zw.Close()
		f.Close()
		return zipPath, "", walkErr
	}
	if err := zw.Close(); err != nil {
		f.Close()
		return zipPath, "", err
	}
	if err := f.Close(); err != nil {
		return zipPath, "", err
	}
	sum := hw.Sum()
	side := fmt.Sprintf("%s  %s\n", sum, filepath.Base(zipPath))
	if err := os.WriteFile(zipPath+".sha256", []byte(side), 0o640); err != nil {
		return zipPath, sum, err
	}
	return zipPath, sum, nil
}
