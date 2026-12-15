package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/DanielDz21/pentefino-forense/internal/parecer"
)

// cmdExplicar pede a um modelo de linguagem uma explicação dos achados de uma
// análise. É opcional, nunca roda na coleta e só envia um resumo com os nomes
// trocados por apelidos.
func cmdExplicar(args []string, entrada io.Reader) error {
	fl := flag.NewFlagSet("explicar", flag.ExitOnError)
	externo := fl.Bool("externo", false, "usar a API da Anthropic em vez do modelo local (o resumo sai desta máquina; a chave vem de ANTHROPIC_API_KEY)")
	modelo := fl.String("modelo", "", "modelo a usar (padrão: o primeiro instalado no Ollama; com -externo, "+parecer.ModeloAnthropic+")")
	ollama := fl.String("ollama", parecer.OllamaPadrao, "endereço do Ollama")
	ocultar := fl.String("ocultar", "", "termos que não podem sair, separados por vírgula (nome da empresa, de sistemas internos)")
	ocultarArq := fl.String("ocultar-arquivo", "", "arquivo com um termo por linha, para o mesmo fim")
	semTrechos := fl.Bool("sem-trechos", false, "não enviar trecho de evidência (padrão com -externo)")
	comTrechos := fl.Bool("com-trechos", false, "com -externo, enviar também um trecho de evidência por indício, com os nomes trocados")
	soMostrar := fl.Bool("so-mostrar", false, "gravar o que seria enviado e parar, sem chamar modelo nenhum")
	sim := fl.Bool("sim", false, "não pedir confirmação antes de enviar para fora desta máquina")
	fl.Usage = func() {
		fmt.Fprintln(os.Stderr, "uso: pentefino explicar [opções] <pasta da análise>\n\nEscreve parecer.md na pasta da análise: uma explicação em linguagem comum, gerada por modelo de\nlinguagem a partir de um resumo dos achados com máquinas, usuários, endereços e caminhos trocados\npor apelidos. Por padrão usa um Ollama nesta máquina e nada sai dela.\n\nOpções:")
		fl.PrintDefaults()
	}
	_ = fl.Parse(args)
	if fl.NArg() != 1 {
		fl.Usage()
		return fmt.Errorf("informe a pasta gerada por \"pentefino analisar\"")
	}
	pasta := fl.Arg(0)

	var termos []string
	for _, t := range strings.Split(*ocultar, ",") {
		if t = strings.TrimSpace(t); t != "" {
			termos = append(termos, t)
		}
	}
	if *ocultarArq != "" {
		dados, err := os.ReadFile(*ocultarArq)
		if err != nil {
			return err
		}
		for _, t := range strings.Split(string(dados), "\n") {
			if t = strings.TrimSpace(t); t != "" && !strings.HasPrefix(t, "#") {
				termos = append(termos, t)
			}
		}
	}
	local := !*externo && parecer.NaPropriaMaquina(*ollama)
	p, err := parecer.Preparar(parecer.Opcoes{Pasta: pasta, Ocultar: termos, SemTrechos: *semTrechos || (!local && !*comTrechos)})
	if err != nil {
		return err
	}
	r := p.Resumo
	fmt.Printf("resumo pronto: %d indício(s), %d valor(es) trocado(s) por apelido, %d caracteres\n", r.Passos, r.Apelidos.Total(), len(p.Enviado))
	fmt.Printf("  o que o modelo recebe: %s\n", filepath.Join(pasta, parecer.ArquivoEnviado))
	fmt.Printf("  tabela de volta (não sai daqui): %s\n", filepath.Join(pasta, parecer.ArquivoApelidos))
	if r.DeFora > 0 {
		fmt.Printf("  aviso: %d indício(s) não couberam no resumo\n", r.DeFora)
	}
	if *soMostrar {
		fmt.Println("nada foi enviado (-so-mostrar)")
		return nil
	}

	var m parecer.Modelo
	if *externo {
		m = &parecer.Anthropic{Chave: os.Getenv("ANTHROPIC_API_KEY"), Modelo: *modelo}
	} else {
		m = &parecer.Ollama{Endereco: *ollama, Modelo: *modelo}
	}
	if !local {
		fmt.Printf("\nATENÇÃO: o resumo vai sair desta máquina, para %s.\n", m.Destino())
		fmt.Println("A troca por apelidos reconhece nomes de máquina e de usuário, endereços, domínios, hashes e caminhos.")
		fmt.Println("Texto livre fora desses padrões (um nome de empresa num título, por exemplo) só é trocado se estiver em -ocultar.")
		fmt.Printf("Leia %s antes de continuar.\n", filepath.Join(pasta, parecer.ArquivoEnviado))
		if !*sim {
			fmt.Print("Enviar? Digite \"enviar\" para confirmar: ")
			linha, _ := bufio.NewReader(entrada).ReadString('\n')
			if strings.TrimSpace(strings.ToLower(linha)) != "enviar" {
				return fmt.Errorf("envio não confirmado: nada saiu desta máquina")
			}
		}
	}
	fmt.Printf("pedindo a explicação a %s (pode levar alguns minutos)...\n", m.Destino())
	arq, err := p.Explicar(context.Background(), m)
	if err != nil {
		return err
	}
	fmt.Printf("parecer gravado em %s\n", arq)
	fmt.Println("É texto gerado por modelo: confira cada ponto no relatório antes de usar.")
	return nil
}
