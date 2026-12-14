//go:build ignore

// gerar_pacote monta regras/sigmahq.zip a partir de um clone do SigmaHQ:
//
//	git clone --depth 1 https://github.com/SigmaHQ/sigma /tmp/sigma
//	go run gerar_pacote.go /tmp/sigma
//
// Critérios: regras de rules/windows com status stable ou test e nível
// medium, high ou critical, que o motor consegue compilar. O zip guarda os
// arquivos originais sem alteração (exigência de atribuição da DRL 1.1),
// a licença e o commit de origem.
package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/sigma"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "uso: go run gerar_pacote.go <clone do SigmaHQ>")
		os.Exit(2)
	}
	raiz := os.Args[1]
	commit, err := exec.Command("git", "-C", raiz, "log", "-1", "--format=%H %cs").Output()
	if err != nil {
		panic(err)
	}
	var arquivos []string
	filepath.WalkDir(filepath.Join(raiz, "rules", "windows"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".yml") {
			arquivos = append(arquivos, p)
		}
		return nil
	})
	sort.Strings(arquivos)
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	data := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	escrever := func(nome string, b []byte) {
		w, err := z.CreateHeader(&zip.FileHeader{Name: nome, Method: zip.Deflate, Modified: data})
		if err != nil {
			panic(err)
		}
		w.Write(b)
	}
	var c sigma.Conjunto
	fora := map[string]int{}
	for _, p := range arquivos {
		b, _ := os.ReadFile(p)
		rel, _ := filepath.Rel(raiz, p)
		rel = filepath.ToSlash(rel)
		antes := len(c.Regras)
		c.Adicionar(b, rel)
		if len(c.Regras) == antes {
			continue
		}
		r := c.Regras[len(c.Regras)-1]
		if r.Status != "stable" && r.Status != "test" {
			fora["status "+r.Status]++
			continue
		}
		if r.Nivel != "medium" && r.Nivel != "high" && r.Nivel != "critical" {
			fora["nível "+r.Nivel]++
			continue
		}
		escrever(rel, b)
		fora["incluídas"]++
	}
	// texto da DRL 1.1 (github.com/SigmaHQ/Detection-Rule-License), mantido em regras/
	lic, err := os.ReadFile("regras/LICENSE.Detection.Rules.md")
	if err != nil {
		panic(err)
	}
	escrever("LICENSE.Detection.Rules.md", lic)
	escrever("VERSAO", []byte("SigmaHQ "+strings.TrimSpace(string(commit))+"\n"))
	z.Close()
	if err := os.WriteFile("regras/sigmahq.zip", buf.Bytes(), 0o644); err != nil {
		panic(err)
	}
	fmt.Println(c.Resumo())
	fmt.Println(fora)
	fmt.Printf("regras/sigmahq.zip: %d KB\n", buf.Len()/1024)
}
