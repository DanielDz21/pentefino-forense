// Comando pacotes gera, a partir dos binários já compilados pelo build.sh, os
// pacotes de instalação da release: .deb e .rpm (Linux), a imagem de contêiner
// da central (formato OCI) e os manifestos do winget, do Scoop e do Homebrew.
// Uso interno do build.sh:
//
//	go run ./cmd/pacotes -versao v1.0.0 -saida dist
//
// Tudo é escrito aqui mesmo, sem dpkg, rpmbuild nem docker, para que o
// resultado dependa só dos binários e da versão: datas fixas, donos fixos,
// compressão sem carimbo. O mesmo commit gera pacotes idênticos byte a byte.
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	nomePacote = "pentefino-forense"
	resumo     = "Coletor e analisador de triagem forense para Windows e Linux"
	descricao  = "Binário único que coleta evidências por ordem de volatilidade, sela o pacote (SHA-256, manifesto, cadeia de custódia, assinatura e carimbo do tempo) e analisa o que coletou, com relatório em HTML e PDF."
	endereco   = "https://github.com/DanielDz21/pentefino-forense"
	licenca    = "Apache-2.0"
	mantenedor = "Projeto Pente-fino Forense <noreply@github.com>"
	// Data fixa de todos os arquivos dentro dos pacotes (2027-01-01 UTC): o
	// pacote não pode mudar com o dia em que foi montado.
	dataFixa = 1798761600
)

// arquivo é um arquivo instalado pelo pacote.
type arquivo struct {
	caminho string // absoluto, com barras
	modo    uint32
	dados   []byte
}

func main() {
	versao := flag.String("versao", "", "versão da release (ex.: v1.0.0)")
	saida := flag.String("saida", "dist", "pasta com os binários do build.sh; os pacotes saem nela")
	flag.Parse()
	if err := gerar(*versao, *saida, "."); err != nil {
		fmt.Fprintln(os.Stderr, "pacotes:", err)
		os.Exit(1)
	}
}

var reVersao = regexp.MustCompile(`^v?(\d+\.\d+\.\d+)(?:-([0-9A-Za-z.]+))?$`)

// versaoDePacote converte a versão da release na que os gerenciadores de
// pacote aceitam. O que não é versão (commit, "dev") vira 0.0.0 com o texto
// depois, para nunca passar na frente de uma release.
func versaoDePacote(v string) (numero, pre string) {
	if m := reVersao.FindStringSubmatch(v); m != nil {
		return m[1], m[2]
	}
	limpo := regexp.MustCompile(`[^0-9A-Za-z.]+`).ReplaceAllString(v, ".")
	return "0.0.0", strings.Trim(limpo, ".")
}

func gerar(versao, saida, raiz string) error {
	if versao == "" {
		return fmt.Errorf("informe -versao")
	}
	num, pre := versaoDePacote(versao)
	doc := map[string][]byte{}
	for _, n := range []string{"LICENSE", "NOTICE"} {
		b, err := os.ReadFile(filepath.Join(raiz, n))
		if err != nil {
			return err
		}
		doc[n] = b
	}
	somas := map[string]string{}
	gravar := func(nome string, dados []byte) error {
		if err := os.WriteFile(filepath.Join(saida, nome), dados, 0o644); err != nil {
			return err
		}
		h := sha256.Sum256(dados)
		somas[nome] = hex.EncodeToString(h[:])
		fmt.Println("gerado", filepath.Join(saida, nome))
		return nil
	}
	binarios := map[string][]byte{}
	for _, arq := range []string{"amd64", "arm64"} {
		bin, err := os.ReadFile(filepath.Join(saida, "pentefino_linux_"+arq))
		if err != nil {
			return fmt.Errorf("binário do Linux %s não encontrado em %s (rode o build.sh antes): %w", arq, saida, err)
		}
		binarios[arq] = bin
		arqs := []arquivo{
			{"/usr/bin/pentefino", 0o755, bin},
			{"/usr/share/doc/" + nomePacote + "/LICENSE", 0o644, doc["LICENSE"]},
			{"/usr/share/doc/" + nomePacote + "/NOTICE", 0o644, doc["NOTICE"]},
		}
		deb, err := montarDeb(num, pre, arq, arqs)
		if err != nil {
			return err
		}
		if err := gravar(fmt.Sprintf("%s_%s_%s.deb", nomePacote, versaoDeb(num, pre), arq), deb); err != nil {
			return err
		}
		arqRPM := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[arq]
		rpm, err := montarRPM(num, pre, arqRPM, arqs)
		if err != nil {
			return err
		}
		if err := gravar(fmt.Sprintf("%s-%s-%s.%s.rpm", nomePacote, num, lancamentoRPM(pre), arqRPM), rpm); err != nil {
			return err
		}
		img, err := montarImagem(versao, arq, bin, doc)
		if err != nil {
			return err
		}
		if err := gravar(fmt.Sprintf("pentefino-central_%s_linux_%s.oci.tar", versao, arq), img); err != nil {
			return err
		}
	}
	// Os manifestos apontam para os binários da release pelo SHA-256.
	hashes := map[string]string{}
	for _, n := range []string{"pentefino_windows_amd64.exe", "pentefino_windows_arm64.exe", "pentefino_linux_amd64", "pentefino_linux_arm64"} {
		b, err := os.ReadFile(filepath.Join(saida, n))
		if err != nil {
			return err
		}
		h := sha256.Sum256(b)
		hashes[n] = hex.EncodeToString(h[:])
	}
	for nome, texto := range manifestos(versao, num, pre, hashes) {
		if err := gravar(nome, []byte(texto)); err != nil {
			return err
		}
	}
	return nil
}

// gzipFixo comprime sem nome, sem data e sem sistema de origem no cabeçalho.
func gzipFixo(dados []byte) ([]byte, error) {
	var b bytes.Buffer
	w, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	w.Header.OS = 255
	if _, err := w.Write(dados); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// pastasDe devolve, em ordem, todas as pastas acima dos arquivos.
func pastasDe(arqs []arquivo) []string {
	visto := map[string]bool{}
	var out []string
	for _, a := range arqs {
		partes := strings.Split(strings.Trim(a.caminho, "/"), "/")
		for i := 1; i < len(partes); i++ {
			p := "/" + strings.Join(partes[:i], "/")
			if !visto[p] {
				visto[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}
