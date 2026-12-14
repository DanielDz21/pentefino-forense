package main

import (
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/DanielDz21/pentefino-forense/internal/analysis"
	"github.com/DanielDz21/pentefino-forense/internal/cifra"
	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

// cmdConsolidar cruza as coletas de várias máquinas do mesmo incidente.
func cmdConsolidar(args []string) error {
	fl := flag.NewFlagSet("consolidar", flag.ExitOnError)
	ioc := fl.String("ioc", "", "arquivo com indicadores (hashes, IPs, domínios), procurados em todas as máquinas")
	yara := fl.String("yara", "", "arquivo de regras YARA (requer o binário yara instalado)")
	sigmaDir := fl.String("sigma", "", "pasta com regras Sigma adicionais (.yml)")
	semSigma := fl.Bool("sem-sigma", false, "não aplicar regras Sigma aos logs EVTX")
	regras := fl.String("regras", "", "pasta com regras de achado da equipe (*.yaml)")
	falsoPos := registrarFalsoPositivo(fl, true)
	saida := fl.String("saida", "", "pasta do consolidado (padrão: \"consolidado\" dentro da primeira pasta informada)")
	var pos []string
	for len(args) > 0 {
		_ = fl.Parse(args)
		if fl.NArg() == 0 {
			break
		}
		pos = append(pos, fl.Arg(0))
		args = fl.Args()[1:]
	}
	if len(pos) == 0 {
		return fmt.Errorf("uso: pentefino consolidar [-ioc arquivo] [-saida pasta] <pasta com as coletas | pacote.zip ...>")
	}
	if *saida == "" {
		*saida = "consolidado"
		if info, err := os.Stat(pos[0]); err == nil && info.IsDir() {
			*saida = filepath.Join(pos[0], "consolidado")
		}
	}
	coletas, cifrados, err := acharColetas(pos, *saida)
	if err != nil {
		return err
	}
	for _, c := range cifrados {
		fmt.Fprintf(os.Stderr, "aviso: %s está cifrado e ficou de fora; abra com \"pentefino decifrar\"\n", c)
	}
	if len(coletas) == 0 {
		return fmt.Errorf("nenhuma coleta (.zip ou pasta com %s) encontrada", evidence.ManifestFile)
	}
	fmt.Printf("consolidando %d coleta(s)\n", len(coletas))
	op := analysis.Opcoes{IOC: *ioc, YARA: *yara, Sigma: *sigmaDir, SemSigma: *semSigma, Regras: *regras}
	falsoPos.aplicar(&op)
	c, err := analysis.Consolidar(coletas, op, version, *saida, func(f string, a ...any) { fmt.Printf("  "+f+"\n", a...) })
	if err != nil {
		for _, a := range c.Avisos {
			fmt.Fprintln(os.Stderr, "aviso:", a)
		}
		return err
	}
	arqs, err := c.Gravar(*saida)
	if err != nil {
		return err
	}
	fmt.Printf("\n%-3s %-28s %-8s %-14s %-6s %s\n", "#", "MÁQUINA", "SISTEMA", "RISCO", "RAROS", "IOC")
	for _, m := range c.Maquinas {
		fmt.Printf("%-3d %-28s %-8s %3d %-10s %-6d %d\n", m.Posicao, m.Host, m.SO, m.Risco.Pontuacao, m.Risco.Faixa, m.Raros, m.IOCs)
	}
	mostrados := 0
	for _, r := range c.Raros {
		if r.Peso >= analysis.Alta && mostrados < 15 {
			if mostrados == 0 {
				fmt.Println("\nItens raros de peso alto:")
			}
			fmt.Printf("  [%s] %s: %s\n", strings.Join(r.Maquinas, ", "), r.Categoria, r.Item)
			mostrados++
		}
	}
	for _, i := range c.IOCs {
		fmt.Printf("  IOC em %d de %d (%s): %s\n", len(i.Maquinas), i.De, strings.Join(i.Maquinas, ", "), i.Titulo)
	}
	for _, a := range c.Avisos {
		fmt.Println("aviso:", a)
	}
	fmt.Printf("\nconsolidado: %s\n", arqs[0])
	return nil
}

// acharColetas resolve os argumentos em coletas: um .zip, uma pasta de coleta
// ou uma pasta que as contém (como a saída do "pentefino remoto"). Quando uma
// coleta aparece como pasta e como .zip, vale o .zip, que é o pacote selado.
func acharColetas(args []string, saida string) (coletas, cifrados []string, err error) {
	ehColeta := func(p string) bool {
		_, err := os.Stat(filepath.Join(p, evidence.ManifestFile))
		return err == nil
	}
	saidaAbs, _ := filepath.Abs(saida)
	visto := map[string]bool{}
	junta := func(p string) {
		if !visto[p] {
			visto[p] = true
			coletas = append(coletas, p)
		}
	}
	for _, a := range args {
		info, err := os.Stat(a)
		if err != nil {
			return nil, nil, err
		}
		switch {
		case !info.IsDir() && cifra.Cifrado(a):
			cifrados = append(cifrados, a)
		case !info.IsDir() || ehColeta(a):
			junta(a)
		default:
			err := filepath.WalkDir(a, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if abs, _ := filepath.Abs(p); d.IsDir() && (abs == saidaAbs || strings.HasSuffix(p, "_analise")) {
					return filepath.SkipDir
				}
				switch {
				case d.IsDir() && ehColeta(p):
					if _, err := os.Stat(p + ".zip"); err != nil {
						junta(p)
					}
					return filepath.SkipDir
				case !d.IsDir() && strings.HasSuffix(strings.ToLower(p), ".zip"):
					junta(p)
				case !d.IsDir() && strings.HasSuffix(p, cifra.Extensao) && cifra.Cifrado(p):
					cifrados = append(cifrados, p)
				}
				return nil
			})
			if err != nil {
				return nil, nil, err
			}
		}
	}
	sort.Strings(coletas)
	return coletas, cifrados, nil
}
