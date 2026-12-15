package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/DanielDz21/pentefino-forense/internal/assinatura"
	"github.com/DanielDz21/pentefino-forense/internal/contencao"
)

func listaDe(s string) []string {
	var l []string
	for _, t := range strings.Split(s, ",") {
		if t = strings.TrimSpace(t); t != "" {
			l = append(l, t)
		}
	}
	return l
}

// cmdConter aplica ou desfaz medidas de contenção na máquina atual. Só roda
// com o pacote da coleta desta máquina já selado.
func cmdConter(args []string, entrada io.Reader) error {
	fl := flag.NewFlagSet("conter", flag.ExitOnError)
	pacote := fl.String("pacote", "", "pacote da coleta desta máquina, já selado (.zip ou pasta) (obrigatório)")
	isolar := fl.Bool("isolar", false, "isolar a máquina da rede, mantendo só os endereços de -manter")
	manter := fl.String("manter", "", "endereços IP que continuam alcançáveis (a equipe), separados por vírgula")
	semAcesso := fl.Bool("sem-acesso", false, "com -isolar: não manter endereço nenhum (a máquina só será operada pelo console)")
	contas := fl.String("bloquear-conta", "", "contas locais a bloquear, separadas por vírgula")
	procs := fl.String("suspender", "", "números (PID) dos processos a suspender, separados por vírgula")
	desfazer := fl.Bool("desfazer", false, "desfazer as medidas ativas, da mais recente para a mais antiga")
	so := fl.Int("so", 0, "com -desfazer: desfazer só a medida com este id")
	estado := fl.Bool("estado", false, "mostrar as medidas registradas e quais estão ativas")
	chave := fl.String("chave", "", "chave privada (pentefino chaves) para assinar o registro de contenção")
	operador := fl.String("operador", "", "nome de quem está aplicando as medidas")
	sim := fl.Bool("sim", false, "não pedir confirmação")
	fl.Usage = func() {
		fmt.Fprintln(os.Stderr, "uso: pentefino conter -pacote <pacote> [-isolar -manter <ip,...>] [-bloquear-conta <nome,...>] [-suspender <pid,...>]\n     pentefino conter -pacote <pacote> -desfazer [-so <id>]\n     pentefino conter -pacote <pacote> -estado\n\nMedidas de contenção que podem ser desfeitas, na máquina atual. Só roda depois que a coleta desta\nmáquina está selada. Cada medida fica registrada ao lado do pacote, com o modo de desfazer.\n\nOpções:")
		fl.PrintDefaults()
	}
	_ = fl.Parse(args)
	if *pacote == "" || fl.NArg() != 0 {
		fl.Usage()
		return fmt.Errorf("informe -pacote com o pacote da coleta desta máquina")
	}

	if *estado {
		arq := contencao.ArquivoDoRegistro(*pacote)
		rs, err := contencao.Ler(arq)
		if err != nil {
			return err
		}
		if len(rs) == 0 {
			fmt.Println("nenhuma medida de contenção registrada para este pacote")
			return nil
		}
		ativa := map[int]bool{}
		for _, r := range contencao.Ativas(rs) {
			ativa[r.ID] = true
		}
		fmt.Println("registro:", arq)
		for _, r := range rs {
			situacao := r.Resultado
			if ativa[r.ID] {
				situacao = "ATIVA"
			} else if r.OK() && r.Acao != contencao.AcaoDesfazer {
				situacao = "desfeita"
			}
			fmt.Printf("  %2d  %s  %-18s %s  [%s]\n", r.ID, r.Quando.Format("02/01/2006 15:04:05 UTC"), r.Acao, r.Alvo, situacao)
		}
		return nil
	}

	if !isPrivileged() {
		return fmt.Errorf("a contenção precisa de permissão de administrador (root no Linux, janela elevada no Windows)")
	}
	s, err := contencao.Abrir(*pacote, runtime.GOOS)
	if err != nil {
		return err
	}
	s.Operador = *operador
	if *chave != "" {
		if s.Chave, err = assinatura.LerPrivada(*chave); err != nil {
			return err
		}
	}
	confirmar := func(palavra string) error {
		if *sim {
			return nil
		}
		fmt.Printf("Digite %q para confirmar: ", palavra)
		linha, _ := bufio.NewReader(entrada).ReadString('\n')
		if strings.TrimSpace(strings.ToLower(linha)) != palavra {
			return fmt.Errorf("não confirmado: nada foi alterado")
		}
		return nil
	}

	if *desfazer {
		rs, err := contencao.Ler(s.Arquivo)
		if err != nil {
			return err
		}
		fmt.Println("medidas ativas que serão desfeitas:")
		n := 0
		for _, r := range contencao.Ativas(rs) {
			if *so == 0 || r.ID == *so {
				fmt.Printf("  %d  %s: %s\n", r.ID, r.Acao, r.Alvo)
				n++
			}
		}
		if n == 0 {
			return fmt.Errorf("não há medida ativa para desfazer")
		}
		if err := confirmar("desfazer"); err != nil {
			return err
		}
		feitos, err := s.Desfazer(*so)
		for _, r := range feitos {
			fmt.Printf("  %s  [%s]\n", r.Alvo, r.Resultado)
			for _, c := range r.Comandos {
				fmt.Println("      " + c)
			}
		}
		fmt.Println("registro:", s.Arquivo)
		return err
	}

	p := contencao.Pedido{Isolar: *isolar, SemAcesso: *semAcesso, Contas: listaDe(*contas)}
	for _, t := range listaDe(*manter) {
		ip, err := netip.ParseAddr(t)
		if err != nil {
			return fmt.Errorf("-manter: %q não é um endereço IP", t)
		}
		p.Manter = append(p.Manter, ip.Unmap())
	}
	for _, t := range listaDe(*procs) {
		pid, err := strconv.Atoi(t)
		if err != nil {
			return fmt.Errorf("-suspender: %q não é um número de processo", t)
		}
		p.Processos = append(p.Processos, pid)
	}
	if p.Vazio() {
		fl.Usage()
		return fmt.Errorf("nenhuma medida pedida: use -isolar, -bloquear-conta ou -suspender")
	}
	if !p.Isolar && (len(p.Manter) > 0 || p.SemAcesso) {
		return fmt.Errorf("-manter e -sem-acesso só valem com -isolar")
	}
	ms, avisos, err := s.Planejar(p)
	if err != nil {
		return err
	}
	fmt.Printf("pacote conferido: %s (íntegro, desta máquina)\n\nmedidas a aplicar em %s:\n", *pacote, s.Maquina)
	for _, l := range contencao.Descrever(ms) {
		fmt.Println("  " + l)
	}
	for _, a := range avisos {
		fmt.Println("aviso:", a)
	}
	fmt.Println("\nA contenção muda o estado da máquina: o que for coletado depois dela já não mostra a máquina como estava.")
	if err := confirmar("conter"); err != nil {
		return err
	}
	feitos, err := s.Aplicar(ms)
	for _, r := range feitos {
		fmt.Printf("  %d  %s: %s  [%s]\n", r.ID, r.Acao, r.Alvo, r.Resultado)
	}
	fmt.Println("registro:", s.Arquivo)
	if err != nil {
		return err
	}
	fmt.Printf("para desfazer: pentefino conter -pacote %s -desfazer\n", *pacote)
	return nil
}
