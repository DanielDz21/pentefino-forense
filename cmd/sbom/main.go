// Comando sbom gera a lista de componentes (SBOM) da release no formato
// CycloneDX 1.5, lendo de cada binário as dependências que o compilador
// realmente embutiu (debug/buildinfo). Uso interno do build.sh:
//
//	go run ./cmd/sbom -versao v1.0.0 dist/pentefino_linux_amd64 ... > pentefino-forense.cdx.json
//
// A saída depende só dos binários e da versão: não leva data nem identificador
// aleatório, para que o SBOM também seja reproduzível.
package main

import (
	"archive/zip"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type licenca struct {
	License struct {
		ID   string `json:"id,omitempty"`
		Name string `json:"name,omitempty"`
	} `json:"license"`
}

type propriedade struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type componente struct {
	Type        string        `json:"type"`
	BOMRef      string        `json:"bom-ref"`
	Name        string        `json:"name"`
	Version     string        `json:"version,omitempty"`
	Description string        `json:"description,omitempty"`
	Hashes      []hash        `json:"hashes,omitempty"`
	Licenses    []licenca     `json:"licenses,omitempty"`
	PURL        string        `json:"purl,omitempty"`
	Properties  []propriedade `json:"properties,omitempty"`
	Components  []componente  `json:"components,omitempty"`
}

type dependencia struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type bom struct {
	BOMFormat    string `json:"bomFormat"`
	SpecVersion  string `json:"specVersion"`
	SerialNumber string `json:"serialNumber"`
	Version      int    `json:"version"`
	Metadata     struct {
		Component componente `json:"component"`
	} `json:"metadata"`
	Components   []componente  `json:"components"`
	Dependencies []dependencia `json:"dependencies"`
}

// licencas dos módulos de que o projeto depende (as mesmas do NOTICE). Módulo
// novo sem licença registrada aqui interrompe o build: é o lembrete de
// conferir a licença e atualizar o NOTICE.
var licencas = map[string]string{
	"filippo.io/age":                     "BSD-3-Clause",
	"golang.org/x/crypto":                "BSD-3-Clause",
	"golang.org/x/sys":                   "BSD-3-Clause",
	"gopkg.in/yaml.v3":                   "MIT AND Apache-2.0",
	"software.sslmate.com/src/go-pkcs12": "BSD-3-Clause",
	"stdlib":                             "BSD-3-Clause",
}

func lic(id string) []licenca {
	var l licenca
	if strings.Contains(id, " ") {
		l.License.Name = id
	} else {
		l.License.ID = id
	}
	return []licenca{l}
}

func sha256Arquivo(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func falha(err error) {
	fmt.Fprintln(os.Stderr, "sbom:", err)
	os.Exit(1)
}

func main() {
	versao := flag.String("versao", "dev", "versão da release")
	sigma := flag.String("sigma", "internal/sigma/regras/sigmahq.zip", "pacote de regras Sigma embutido no binário")
	flag.Parse()
	if flag.NArg() == 0 {
		falha(fmt.Errorf("informe os binários"))
	}
	var b bom
	b.BOMFormat, b.SpecVersion, b.Version = "CycloneDX", "1.5", 1
	raiz := componente{Type: "application", BOMRef: "pentefino-forense", Name: "pentefino-forense", Version: *versao,
		Description: "Coletor e analisador de triagem forense para Windows e Linux", Licenses: lic("Apache-2.0"),
		PURL: "pkg:golang/github.com/DanielDz21/pentefino-forense@" + *versao}
	mods := map[string]componente{}
	semente := sha256.New()
	fmt.Fprintln(semente, *versao)
	for _, p := range flag.Args() {
		info, err := buildinfo.ReadFile(p)
		if err != nil {
			falha(fmt.Errorf("%s: %w", p, err))
		}
		soma, err := sha256Arquivo(p)
		if err != nil {
			falha(err)
		}
		fmt.Fprintln(semente, soma)
		var so, arq string
		for _, s := range info.Settings {
			switch s.Key {
			case "GOOS":
				so = s.Value
			case "GOARCH":
				arq = s.Value
			}
		}
		raiz.Components = append(raiz.Components, componente{Type: "file", BOMRef: "arquivo:" + filepath.Base(p), Name: filepath.Base(p), Version: *versao,
			Hashes:     []hash{{"SHA-256", soma}},
			Properties: []propriedade{{"pentefino:goos", so}, {"pentefino:goarch", arq}, {"pentefino:go", info.GoVersion}}})
		go_ := strings.TrimPrefix(info.GoVersion, "go")
		mods["stdlib"] = componente{Type: "library", BOMRef: "pkg:golang/stdlib@" + go_, Name: "stdlib", Version: go_,
			Description: "Biblioteca padrão do Go", Licenses: lic(licencas["stdlib"]), PURL: "pkg:golang/stdlib@v" + go_}
		for _, d := range info.Deps {
			if d.Replace != nil {
				d = d.Replace
			}
			l, ok := licencas[d.Path]
			if !ok {
				falha(fmt.Errorf("módulo %s sem licença registrada em cmd/sbom (e no NOTICE)", d.Path))
			}
			c := componente{Type: "library", BOMRef: "pkg:golang/" + d.Path + "@" + d.Version, Name: d.Path, Version: d.Version,
				Licenses: lic(l), PURL: "pkg:golang/" + d.Path + "@" + d.Version}
			// "h1:" do go.sum: SHA-256 da árvore do módulo, em base64
			if raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(d.Sum, "h1:")); err == nil && len(raw) == 32 {
				c.Properties = []propriedade{{"pentefino:go.sum", d.Sum}}
			}
			mods[d.Path] = c
		}
	}
	// As regras Sigma embutidas não são código, mas vão dentro do binário e têm licença própria.
	if soma, err := sha256Arquivo(*sigma); err == nil {
		n := 0
		if z, err := zip.OpenReader(*sigma); err == nil {
			for _, f := range z.File {
				if strings.HasSuffix(f.Name, ".yml") {
					n++
				}
			}
			z.Close()
		}
		c := componente{Type: "data", BOMRef: "sigmahq-regras", Name: "SigmaHQ rules (seleção embutida)", Version: soma[:12],
			Description: fmt.Sprintf("%d regras de detecção Sigma embutidas no binário", n), Hashes: []hash{{"SHA-256", soma}}}
		c.Licenses = lic("Detection Rule License (DRL) 1.1")
		mods["~sigma"] = c
		fmt.Fprintln(semente, soma)
	} else {
		falha(err)
	}
	nomes := make([]string, 0, len(mods))
	for n := range mods {
		nomes = append(nomes, n)
	}
	sort.Strings(nomes)
	dep := dependencia{Ref: raiz.BOMRef, DependsOn: []string{}}
	for _, n := range nomes {
		b.Components = append(b.Components, mods[n])
		dep.DependsOn = append(dep.DependsOn, mods[n].BOMRef)
	}
	b.Metadata.Component = raiz
	b.Dependencies = []dependencia{dep}
	// identificador derivado do conteúdo (UUID no formato da versão 5), para o SBOM ser reproduzível
	u := semente.Sum(nil)[:16]
	u[6], u[8] = u[6]&0x0f|0x50, u[8]&0x3f|0x80
	b.SerialNumber = fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(b); err != nil {
		falha(err)
	}
}
