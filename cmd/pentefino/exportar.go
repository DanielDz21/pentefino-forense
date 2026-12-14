package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/DanielDz21/pentefino-forense/internal/analysis"
)

// cmdExportar grava a linha do tempo da coleta nos formatos de outras ferramentas.
func cmdExportar(args []string) error {
	fl := flag.NewFlagSet("exportar", flag.ExitOnError)
	formato := fl.String("formato", "todos", "timesketch | ecs | ecs-bulk | l2tcsv | bodyfile, separados por vírgula, ou \"todos\"")
	saida := fl.String("saida", "", "pasta de destino (padrão: <coleta>_exportacao ao lado da coleta)")
	ioc := fl.String("ioc", "", "arquivo com indicadores, para que os achados de IOC entrem na linha do tempo")
	sigmaDir := fl.String("sigma", "", "pasta com regras Sigma adicionais (.yml)")
	semSigma := fl.Bool("sem-sigma", false, "não aplicar regras Sigma aos logs EVTX")
	var pos []string
	for len(args) > 0 {
		_ = fl.Parse(args)
		if fl.NArg() == 0 {
			break
		}
		pos = append(pos, fl.Arg(0))
		args = fl.Args()[1:]
	}
	if len(pos) != 1 {
		return fmt.Errorf("uso: pentefino exportar [-formato timesketch,ecs,ecs-bulk,l2tcsv,bodyfile] [-saida pasta] <coleta.zip ou pasta>")
	}
	var formatos []string
	if *formato == "todos" {
		for f := range analysis.FormatosExportacao {
			formatos = append(formatos, f)
		}
	} else {
		for _, f := range strings.Split(*formato, ",") {
			f = strings.ToLower(strings.TrimSpace(f))
			if _, ok := analysis.FormatosExportacao[f]; !ok {
				return fmt.Errorf("formato desconhecido: %q (use timesketch, ecs, ecs-bulk, l2tcsv, bodyfile ou todos)", f)
			}
			formatos = append(formatos, f)
		}
	}
	sort.Strings(formatos)
	alvo := pos[0]
	if *saida == "" {
		*saida = strings.TrimSuffix(strings.TrimRight(alvo, `/\`), ".zip") + "_exportacao"
	}
	r, err := analysis.Analisar(alvo, analysis.Opcoes{IOC: *ioc, Sigma: *sigmaDir, SemSigma: *semSigma}, version)
	if err != nil {
		return err
	}
	c, err := analysis.Abrir(alvo)
	if err != nil {
		return err
	}
	defer c.Fechar()
	antes := len(r.Avisos)
	arqs, err := r.Exportar(c, formatos, *saida)
	for _, a := range arqs {
		info, _ := os.Stat(a)
		fmt.Printf("gerado: %s (%d bytes)\n", a, info.Size())
	}
	for _, a := range r.Avisos[antes:] {
		fmt.Println("aviso:", a)
	}
	if err != nil {
		return err
	}
	fmt.Printf("%d evento(s) da linha do tempo de %s exportado(s)\n", len(r.Eventos), r.Coleta.Hostname)
	return nil
}
