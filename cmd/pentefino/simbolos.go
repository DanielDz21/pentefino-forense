package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/analysis"
	"github.com/DanielDz21/pentefino-forense/internal/artefatos/memoria"
)

// servidorDeSimbolos é o servidor público de símbolos da Microsoft.
const servidorDeSimbolos = "https://msdl.microsoft.com/download/symbols"

// maxPDB limita o download: o PDB do kernel tem de 10 a 20 MB.
const maxPDB = 200 << 20

// cmdSimbolos prepara o perfil de símbolos do kernel do Windows de uma imagem
// de memória. Roda na máquina de análise, nunca na suspeita: é o único passo
// da análise que usa a rede, e só envia a identificação do kernel (a mesma
// para todas as máquinas com aquela atualização do Windows).
func cmdSimbolos(args []string) error {
	fs := flag.NewFlagSet("simbolos", flag.ExitOnError)
	saida := fs.String("saida", "simbolos", "pasta onde gravar os perfis (a mesma que vai em \"analisar -simbolos\")")
	pdb := fs.String("pdb", "", "PDB do kernel (ntkrnlmp.pdb) já baixado, para máquina de análise sem internet; dispensa a coleta")
	servidor := fs.String("servidor", servidorDeSimbolos, "servidor de símbolos (para espelho interno)")
	listar := fs.Bool("listar", false, "só mostra os kernels da imagem e os perfis que o binário já traz; não baixa nada")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "uso: pentefino simbolos [opções] <coleta .zip, pasta da coleta ou imagem de memória>\n     pentefino simbolos -pdb ntkrnlmp.pdb [-saida pasta]")
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)
	gravar := func(b []byte, esperado string) error {
		p, err := memoria.LerPDB(b)
		if err != nil {
			return err
		}
		pf, err := p.Perfil()
		if err != nil {
			return err
		}
		if esperado != "" && pf.GUID != esperado {
			return fmt.Errorf("o PDB recebido é de outro kernel (%s)", pf.GUID)
		}
		js, _ := json.MarshalIndent(pf, "", " ")
		if err := os.MkdirAll(*saida, 0o755); err != nil {
			return err
		}
		arq := filepath.Join(*saida, pf.GUID+".json")
		if err := os.WriteFile(arq, append(js, '\n'), 0o644); err != nil {
			return err
		}
		fmt.Printf("perfil gravado: %s (%d campos)\n", arq, len(pf.Campos))
		return nil
	}
	if *pdb != "" {
		b, err := os.ReadFile(*pdb)
		if err != nil {
			return err
		}
		return gravar(b, "")
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return fmt.Errorf("informe a coleta ou a imagem de memória")
	}
	kernels, err := analysis.KernelsDaMemoria(fs.Arg(0))
	if err != nil {
		return err
	}
	if *listar {
		for _, id := range kernels {
			if _, err := memoria.BuscarPerfilWindows(id, *saida); err == nil {
				fmt.Printf("kernel %s: já há perfil (embutido no binário ou em %s)\n", id, *saida)
			} else {
				fmt.Printf("kernel %s: sem perfil\n", id)
			}
		}
		fmt.Printf("perfis embutidos no binário: %d\n", len(memoria.PerfisEmbutidos()))
		return nil
	}
	// A imagem pode ter restos de outro kernel (o da instalação, ou um arquivo
	// de kernel lido do disco), e nem sempre o mais frequente é o que estava em
	// execução. Vale o perfil com que o kernel em execução é localizado; só se
	// pede ao servidor o que ainda falta, uma identificação por vez.
	if analysis.KernelDaMemoriaAbre(fs.Arg(0), *saida) {
		fmt.Printf("já há perfil para o kernel desta imagem (embutido no binário ou em %s)\n", *saida)
		fmt.Printf("pronto: pentefino analisar -simbolos %s <coleta>\n", *saida)
		return nil
	}
	gravados := 0
	for _, id := range kernels[:min(len(kernels), 4)] {
		if _, err := memoria.BuscarPerfilWindows(id, *saida); err == nil {
			continue // já há perfil e não é o do kernel em execução
		}
		url := fmt.Sprintf("%s/ntkrnlmp.pdb/%s/ntkrnlmp.pdb", *servidor, id)
		fmt.Printf("kernel %s: baixando %s\n", id, url)
		b, err := baixarPDB(url)
		if err == nil {
			err = gravar(b, id)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "kernel %s: %v\n", id, err)
			continue
		}
		gravados++
		if analysis.KernelDaMemoriaAbre(fs.Arg(0), *saida) {
			fmt.Printf("pronto: pentefino analisar -simbolos %s <coleta>\n", *saida)
			return nil
		}
		fmt.Printf("kernel %s: perfil gravado, mas não é o do kernel em execução; tentando a próxima identificação\n", id)
	}
	if gravados > 0 {
		return fmt.Errorf("os perfis foram gravados em %s, mas o kernel em execução não foi localizado com nenhum deles; a análise vai dizer o motivo", *saida)
	}
	return fmt.Errorf("não foi possível preparar os símbolos do kernel da imagem; sem eles a memória não é analisada")
}

func baixarPDB(url string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Microsoft-Symbol-Server/10.0.0.0")
	resp, err := (&http.Client{Timeout: 10 * time.Minute}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("o servidor de símbolos respondeu %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxPDB+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxPDB {
		return nil, fmt.Errorf("PDB maior que %d MB", maxPDB>>20)
	}
	return b, nil
}
