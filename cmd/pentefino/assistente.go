package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/collector"
)

// O assistente é o caminho de quem não usa terminal: abrir o executável com
// duplo clique (sem argumentos) faz algumas perguntas em linguagem comum,
// escolhe o perfil de coleta, pede privilégio de administrador, coleta, e
// abre o relatório no navegador.

// opcaoAssistente é uma resposta possível à pergunta "o que aconteceu?".
type opcaoAssistente struct {
	Rotulo string
	Perfil string
}

// rotulosAssistente dá aos perfis embutidos uma frase de quem está vivendo o
// incidente, e não de quem classifica. Perfil da equipe usa a própria descrição.
var rotulosAssistente = map[string]string{
	"ransomware":         "Arquivos cifrados, com extensão estranha, ou pedido de resgate",
	"vazamento":          "Suspeita de cópia ou envio indevido de dados",
	"conta-comprometida": "Conta ou senha usada por outra pessoa",
	"servidor-web":       "Site ou servidor web alterado ou invadido",
	"volateis":           "Preciso desligar ou isolar a máquina agora: só o que se perde ao desligar",
}

var ordemAssistente = []string{"ransomware", "vazamento", "conta-comprometida", "servidor-web", "volateis"}

func opcoesAssistente(perfis []collector.PerfilCenario) []opcaoAssistente {
	porID := map[string]collector.PerfilCenario{}
	for _, p := range perfis {
		porID[p.ID] = p
	}
	var ops []opcaoAssistente
	for _, id := range ordemAssistente {
		if _, ok := porID[id]; ok {
			ops = append(ops, opcaoAssistente{rotulosAssistente[id], id})
			delete(porID, id)
		}
	}
	var resto []string
	for id := range porID {
		resto = append(resto, id)
	}
	sort.Strings(resto)
	for _, id := range resto {
		ops = append(ops, opcaoAssistente{porID[id].Descricao, id})
	}
	return append(ops,
		opcaoAssistente{"Não sei, ou é outra coisa (coleta rápida, poucos minutos)", "rapido"},
		opcaoAssistente{"Quero a coleta completa (demora mais e ocupa mais espaço)", "completo"})
}

// respostasAssistente é o que o assistente precisa saber para coletar.
type respostasAssistente struct {
	Perfil, Caso, Responsavel, Saida string
}

func (r respostasAssistente) completas() bool {
	return r.Perfil != "" && r.Caso != "" && r.Responsavel != "" && r.Saida != ""
}

// argumentos devolve as opções do "pentefino coletar" equivalentes às respostas.
func (r respostasAssistente) argumentos() []string {
	return []string{"-perfil", r.Perfil, "-caso", r.Caso, "-responsavel", r.Responsavel, "-saida", r.Saida}
}

var errSemResposta = errors.New("a entrada terminou antes das respostas")

// conversa faz as perguntas e lê as respostas, uma por linha.
type conversa struct {
	in  *bufio.Reader
	out io.Writer
}

func (c *conversa) linha() (string, error) {
	s, err := c.in.ReadString('\n')
	if err != nil && s == "" {
		return "", errSemResposta
	}
	return strings.TrimSpace(s), nil
}

func (c *conversa) texto(pergunta, padrao string) (string, error) {
	for {
		if padrao != "" {
			fmt.Fprintf(c.out, "%s [%s]: ", pergunta, padrao)
		} else {
			fmt.Fprintf(c.out, "%s: ", pergunta)
		}
		s, err := c.linha()
		if err != nil {
			return "", err
		}
		if s == "" {
			s = padrao
		}
		if s != "" {
			return s, nil
		}
		fmt.Fprintln(c.out, "  Esta resposta é necessária.")
	}
}

func (c *conversa) escolha(pergunta string, ops []opcaoAssistente) (string, error) {
	fmt.Fprintln(c.out, pergunta)
	for i, o := range ops {
		fmt.Fprintf(c.out, "  %d. %s\n", i+1, o.Rotulo)
	}
	for {
		fmt.Fprintf(c.out, "Digite o número (1 a %d) e aperte Enter: ", len(ops))
		s, err := c.linha()
		if err != nil {
			return "", err
		}
		if n, err := strconv.Atoi(s); err == nil && n >= 1 && n <= len(ops) {
			return ops[n-1].Perfil, nil
		}
		fmt.Fprintln(c.out, "  Não entendi. Digite só o número de uma das opções.")
	}
}

func (c *conversa) simNao(pergunta string, padrao bool) (bool, error) {
	dica := "S/n"
	if !padrao {
		dica = "s/N"
	}
	for {
		fmt.Fprintf(c.out, "%s [%s]: ", pergunta, dica)
		s, err := c.linha()
		if err != nil {
			return false, err
		}
		switch strings.ToLower(s) {
		case "":
			return padrao, nil
		case "s", "sim":
			return true, nil
		case "n", "nao", "não":
			return false, nil
		}
	}
}

const apresentacaoAssistente = `
%s %s: assistente de coleta

Este programa copia, desta máquina, as informações que ajudam a entender um
incidente de segurança, e gera um relatório. Ele não apaga nem altera nada.

Antes de começar:
  - Não desligue nem reinicie a máquina: parte da informação se perde.
  - Se puder, salve a coleta num pendrive ou numa pasta de rede, e não no
    disco da própria máquina.
  - A coleta leva de poucos minutos a meia hora, conforme a opção.

`

// perguntar preenche o que faltar nas respostas.
func perguntar(c *conversa, r respostasAssistente, perfis []collector.PerfilCenario, host, pastaPadrao string, agora time.Time) (respostasAssistente, error) {
	var err error
	if r.Perfil == "" {
		if r.Perfil, err = c.escolha("O que aconteceu?", opcoesAssistente(perfis)); err != nil {
			return r, err
		}
		fmt.Fprintln(c.out)
	}
	if r.Responsavel == "" {
		if r.Responsavel, err = c.texto("Seu nome (fica registrado como responsável pela coleta)", ""); err != nil {
			return r, err
		}
	}
	if r.Caso == "" {
		sugestao := "INC-" + agora.Format("20060102") + "-" + safe(host)
		if r.Caso, err = c.texto("Identificação do caso (número do chamado, se houver)", sugestao); err != nil {
			return r, err
		}
	}
	if r.Saida == "" {
		for {
			if r.Saida, err = c.texto("Pasta onde salvar a coleta", pastaPadrao); err != nil {
				return r, err
			}
			if abs, e := filepath.Abs(r.Saida); e == nil {
				r.Saida = abs
			}
			if e := os.MkdirAll(r.Saida, 0o750); e != nil {
				fmt.Fprintf(c.out, "  Não consegui usar essa pasta (%v). Informe outra.\n", e)
				r.Saida = ""
				continue
			}
			if noDiscoDoSistema(r.Saida) {
				fmt.Fprintln(c.out, "  Atenção: essa pasta fica no disco do sistema desta máquina. Gravar nele pode")
				fmt.Fprintln(c.out, "  sobrescrever vestígios de arquivos apagados. Prefira um pendrive ou a rede.")
				usar, e := c.simNao("  Usar essa pasta mesmo assim?", true)
				if e != nil {
					return r, e
				}
				if !usar {
					r.Saida = ""
					continue
				}
			}
			break
		}
	}
	return r, nil
}

func cmdAssistente(args []string, duploClique bool) error {
	fs := flag.NewFlagSet("assistente", flag.ExitOnError)
	var r respostasAssistente
	fs.StringVar(&r.Perfil, "perfil", "", "responde \"o que aconteceu?\" (rapido, completo ou perfil por cenário)")
	fs.StringVar(&r.Caso, "caso", "", "responde a identificação do caso")
	fs.StringVar(&r.Responsavel, "responsavel", "", "responde o nome de quem coleta")
	fs.StringVar(&r.Saida, "saida", "", "responde a pasta de destino")
	semElevar := fs.Bool("sem-elevar", false, "não pede privilégio de administrador")
	semAbrir := fs.Bool("sem-abrir", false, "não abre o relatório no navegador ao final")
	esperar := fs.Bool("esperar", duploClique, "espera um Enter antes de terminar (a janela não fecha sozinha)")
	_ = fs.Parse(args)

	c := &conversa{in: bufio.NewReader(os.Stdin), out: os.Stdout}
	fim := func(err error) error {
		if *esperar {
			if err != nil {
				fmt.Fprintln(os.Stderr, "erro:", err)
			}
			fmt.Fprint(c.out, "\nAperte Enter para fechar. ")
			_, _ = c.linha()
			if err != nil {
				os.Exit(1)
			}
		}
		return err
	}

	perfis, err := collector.CarregarPerfis("")
	if err != nil {
		return fim(err)
	}
	if !r.completas() {
		fmt.Fprintf(c.out, apresentacaoAssistente, toolName, version)
	}
	host, _ := os.Hostname()
	if r, err = perguntar(c, r, perfis, host, pastaDoExecutavel(), time.Now()); err != nil {
		if errors.Is(err, errSemResposta) && duploClique {
			// Sem console de verdade (agendador, serviço): vale a ajuda de sempre.
			usage()
			os.Exit(2)
		}
		return fim(err)
	}

	if !isPrivileged() && !*semElevar {
		fmt.Fprintln(c.out, "\nA coleta completa precisa de permissão de administrador.")
		if runtime.GOOS == "windows" {
			fmt.Fprintln(c.out, "O Windows vai pedir a confirmação numa janela; a coleta continua em outra janela.")
			exe, _ := os.Executable()
			if err := relancarElevado(exe, append([]string{"assistente", "-esperar", "-sem-elevar"}, r.argumentos()...)); err == nil {
				return nil // a janela elevada assume daqui
			}
			fmt.Fprintln(c.out, "A permissão não foi concedida.")
		} else {
			exe, _ := os.Executable()
			fmt.Fprintf(c.out, "Para coletar tudo, feche este programa e rode:\n  sudo %s\n", exe)
		}
		seguir, err := c.simNao("Continuar sem a permissão? (a coleta fica incompleta)", true)
		if err != nil || !seguir {
			return fim(err)
		}
	}

	fmt.Fprintln(c.out, "\nColetando. Não feche esta janela.")
	fmt.Fprintln(c.out)
	if err := cmdCollect(r.argumentos()); err != nil {
		return fim(err)
	}

	relatorio, veredito := relatorioDaColeta(r.Saida, r.Caso)
	fmt.Fprintln(c.out, "\n----------------------------------------------------------------------")
	fmt.Fprintln(c.out, "Coleta concluída. Tudo foi gravado em:", r.Saida)
	if veredito != "" {
		fmt.Fprintln(c.out, "\nResultado da triagem automática:")
		fmt.Fprintln(c.out, " ", veredito)
	}
	if relatorio != "" {
		fmt.Fprintln(c.out, "\nRelatório:", relatorio)
		if !*semAbrir && abrirNoNavegador(relatorio) {
			fmt.Fprintln(c.out, "O relatório foi aberto no navegador.")
		}
	}
	fmt.Fprintln(c.out, "\nEnvie o arquivo .zip da coleta à equipe de segurança, sem alterar o conteúdo:")
	fmt.Fprintln(c.out, "ele está lacrado, e qualquer mudança é detectada.")
	if pacote := pacoteMaisNovo(r.Saida); pacote != "" {
		exe, _ := os.Executable()
		fmt.Fprintln(c.out, "\nSe a equipe de segurança pedir para conter esta máquina (isolar da rede, bloquear uma conta")
		fmt.Fprintln(c.out, "ou suspender um programa), isso já pode ser feito, e pode ser desfeito depois. Como administrador:")
		fmt.Fprintf(c.out, "  %s conter -pacote %s -isolar -manter <endereço IP da equipe>\n", aspasSePreciso(exe), aspasSePreciso(pacote))
		fmt.Fprintln(c.out, "Combine com a equipe antes de aplicar qualquer medida: ela informa o endereço a manter.")
	}
	return fim(nil)
}

// relatorioDaColeta acha o relatório da coleta mais recente do caso e o
// veredito gravado nele.
func relatorioDaColeta(saida, caso string) (relatorio, veredito string) {
	pastas, _ := filepath.Glob(filepath.Join(saida, "*_"+safe(caso)+"_*_analise"))
	if len(pastas) == 0 {
		return "", ""
	}
	sort.Strings(pastas) // o nome termina no horário da coleta
	pasta := pastas[len(pastas)-1]
	if b, err := os.ReadFile(filepath.Join(pasta, "achados.json")); err == nil {
		var a struct {
			Veredito string `json:"veredito"`
		}
		if json.Unmarshal(b, &a) == nil {
			veredito = a.Veredito
		}
	}
	if html := filepath.Join(pasta, "relatorio.html"); existe(html) {
		relatorio = html
	}
	return relatorio, veredito
}

func existe(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// pastaDoExecutavel sugere gravar ao lado do programa: quem o trouxe num
// pendrive já está no lugar certo.
func pastaDoExecutavel() string {
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		if f, err := os.CreateTemp(dir, ".pentefino-teste-*"); err == nil {
			f.Close()
			os.Remove(f.Name())
			return dir
		}
	}
	if d, err := os.Getwd(); err == nil {
		return d
	}
	return "."
}

// pacoteMaisNovo devolve o .zip mais recente de uma pasta de coleta.
func pacoteMaisNovo(pasta string) string {
	zips, _ := filepath.Glob(filepath.Join(pasta, "*.zip"))
	melhor, quando := "", time.Time{}
	for _, z := range zips {
		if info, err := os.Stat(z); err == nil && info.ModTime().After(quando) {
			melhor, quando = z, info.ModTime()
		}
	}
	return melhor
}

func aspasSePreciso(s string) string {
	if strings.ContainsAny(s, " \t") {
		return `"` + s + `"`
	}
	return s
}
