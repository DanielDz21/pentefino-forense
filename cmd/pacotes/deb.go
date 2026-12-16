package main

import (
	"archive/tar"
	"bytes"
	"crypto/md5"
	"fmt"
	"strings"
	"time"
)

// versaoDeb: a pré-release vai depois de "~", que no Debian ordena antes da versão final.
func versaoDeb(num, pre string) string {
	if pre != "" {
		return num + "~" + pre
	}
	return num
}

// tarFixo monta um tar com dono root, data fixa e as pastas antes dos arquivos.
func tarFixo(arqs []arquivo, prefixo string, comPastas bool) ([]byte, error) {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	data := time.Unix(dataFixa, 0).UTC()
	if comPastas {
		pastas := pastasDe(arqs)
		if prefixo == "./" {
			pastas = append([]string{"/"}, pastas...)
		}
		for _, p := range pastas {
			nome := prefixo + strings.TrimPrefix(p, "/")
			if !strings.HasSuffix(nome, "/") {
				nome += "/"
			}
			if err := w.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: nome, Mode: 0o755, ModTime: data, Uname: "root", Gname: "root", Format: tar.FormatGNU}); err != nil {
				return nil, err
			}
		}
	}
	for _, a := range arqs {
		h := &tar.Header{Typeflag: tar.TypeReg, Name: prefixo + strings.TrimPrefix(a.caminho, "/"), Mode: int64(a.modo), Size: int64(len(a.dados)), ModTime: data, Uname: "root", Gname: "root", Format: tar.FormatGNU}
		if err := w.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := w.Write(a.dados); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// montarDeb escreve um pacote .deb (formato 2.0): um arquivo "ar" com
// debian-binary, control.tar.gz e data.tar.gz.
func montarDeb(num, pre, arq string, arqs []arquivo) ([]byte, error) {
	instalado := 0
	var somas strings.Builder
	for _, a := range arqs {
		instalado += len(a.dados)
		fmt.Fprintf(&somas, "%x  %s\n", md5.Sum(a.dados), strings.TrimPrefix(a.caminho, "/"))
	}
	controle := fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: %s\nMaintainer: %s\nInstalled-Size: %d\nSection: admin\nPriority: optional\nHomepage: %s\nDescription: %s\n %s\n",
		nomePacote, versaoDeb(num, pre), arq, mantenedor, (instalado+1023)/1024, endereco, resumo, descricao)
	ctl, err := tarFixo([]arquivo{{"/control", 0o644, []byte(controle)}, {"/md5sums", 0o644, []byte(somas.String())}}, "./", false)
	if err != nil {
		return nil, err
	}
	dados, err := tarFixo(arqs, "./", true)
	if err != nil {
		return nil, err
	}
	ctlGz, err := gzipFixo(ctl)
	if err != nil {
		return nil, err
	}
	dadosGz, err := gzipFixo(dados)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	membro := func(nome string, conteudo []byte) {
		fmt.Fprintf(&b, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", nome, dataFixa, 0, 0, "100644", len(conteudo))
		b.Write(conteudo)
		if len(conteudo)%2 == 1 {
			b.WriteByte('\n')
		}
	}
	membro("debian-binary", []byte("2.0\n"))
	membro("control.tar.gz", ctlGz)
	membro("data.tar.gz", dadosGz)
	return b.Bytes(), nil
}
