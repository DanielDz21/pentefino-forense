package contencao

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Este arquivo monta os comandos do Linux. Não tem restrição de compilação
// para que os testes rodem em qualquer sistema; quem executa é o "sistema".

const tabelaNft = "pentefino_contencao"

type platLinux struct{ sis sistema }

// regrasNft devolve a tabela que descarta todo o tráfego, menos o da própria
// máquina (lo) e o dos endereços mantidos. Um descarte numa tabela vale mesmo
// que outra tabela aceite o pacote.
func regrasNft(manter []netip.Addr) string {
	var v4, v6 []string
	for _, a := range manter {
		if a.Is4() {
			v4 = append(v4, a.String())
		} else {
			v6 = append(v6, a.String())
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", tabelaNft)
	cadeia := func(nome, gancho, iface, lado string) {
		fmt.Fprintf(&b, "\tchain %s {\n\t\ttype filter hook %s priority -300; policy drop;\n", nome, gancho)
		if iface != "" {
			fmt.Fprintf(&b, "\t\t%s \"lo\" accept\n", iface)
			if len(v4) > 0 {
				fmt.Fprintf(&b, "\t\tip %s { %s } accept\n", lado, strings.Join(v4, ", "))
			}
			if len(v6) > 0 {
				fmt.Fprintf(&b, "\t\tip6 %s { %s } accept\n", lado, strings.Join(v6, ", "))
			}
		}
		b.WriteString("\t}\n")
	}
	cadeia("entrada", "input", "iif", "saddr")
	cadeia("saida", "output", "oif", "daddr")
	cadeia("passagem", "forward", "", "")
	b.WriteString("}\n")
	return b.String()
}

func (p *platLinux) isolar(manter []netip.Addr) (medida, error) {
	if _, err := p.sis.rodar("", "nft", "--version"); err != nil {
		return medida{}, errors.New("o isolamento de rede no Linux usa o nftables e o comando nft não está nesta máquina")
	}
	if _, err := p.sis.rodar("", "nft", "list", "table", "inet", tabelaNft); err == nil {
		return medida{}, errors.New("a rede desta máquina já está isolada por uma contenção anterior: desfaça antes de isolar de novo")
	}
	regras := regrasNft(manter)
	return medida{acao: AcaoIsolar, alvo: "só continua alcançável: " + lista(manter),
		antes:    map[string]string{"tabela": tabelaNft},
		comandos: []string{"nft -f - (tabela inet " + tabelaNft + ": descarta entrada, saída e passagem, menos lo e " + lista(manter) + ")"},
		desfazer: []string{"nft delete table inet " + tabelaNft},
		aplicar: func() error {
			_, err := p.sis.rodar(regras, "nft", "-f", "-")
			return err
		}}, nil
}

func (p *platLinux) liberar(antes map[string]string) ([]string, error) {
	cmd := []string{"nft delete table inet " + tabelaNft}
	if _, err := p.sis.rodar("", "nft", "list", "table", "inet", tabelaNft); err != nil {
		return []string{"a tabela " + tabelaNft + " não existe mais: nada a desfazer"}, nil
	}
	_, err := p.sis.rodar("", "nft", "delete", "table", "inet", tabelaNft)
	return cmd, err
}

// contaNoShadow devolve se a conta está travada e o campo de expiração.
func contaNoShadow(shadow []byte, nome string) (travada bool, expira string, ok bool) {
	for _, l := range strings.Split(string(shadow), "\n") {
		c := strings.Split(l, ":")
		if len(c) >= 8 && c[0] == nome {
			return strings.HasPrefix(c[1], "!"), c[7], true
		}
	}
	return false, "", false
}

func (p *platLinux) bloquearConta(nome string) (medida, error) {
	if nome == "root" {
		return medida{}, errors.New("a conta root não é bloqueada por este comando")
	}
	sh, err := p.sis.ler("/etc/shadow")
	if err != nil {
		return medida{}, fmt.Errorf("não consegui ler /etc/shadow: %w", err)
	}
	travada, expira, ok := contaNoShadow(sh, nome)
	if !ok {
		return medida{}, fmt.Errorf("a conta %q não existe nesta máquina (contas de diretório não são bloqueadas daqui)", nome)
	}
	antes := map[string]string{"conta": nome, "travada": map[bool]string{true: "sim", false: "nao"}[travada], "expira": expira}
	return medida{acao: AcaoConta, alvo: nome, antes: antes,
		comandos: []string{"usermod -L -e 1 " + nome + " (trava a senha e expira a conta; sessões já abertas continuam)"},
		desfazer: comandosDesbloqueio(antes),
		aplicar: func() error {
			_, err := p.sis.rodar("", "usermod", "-L", "-e", "1", nome)
			return err
		}}, nil
}

func comandosDesbloqueio(antes map[string]string) []string {
	data := ""
	if dias, err := strconv.Atoi(antes["expira"]); err == nil && dias > 0 {
		data = time.Unix(int64(dias)*86400, 0).UTC().Format("2006-01-02")
	}
	c := []string{fmt.Sprintf("usermod -e %q %s", data, antes["conta"])}
	if antes["travada"] != "sim" {
		c = append(c, "usermod -U "+antes["conta"])
	}
	return c
}

func (p *platLinux) desbloquearConta(antes map[string]string) ([]string, error) {
	cmds := comandosDesbloqueio(antes)
	data := ""
	if dias, err := strconv.Atoi(antes["expira"]); err == nil && dias > 0 {
		data = time.Unix(int64(dias)*86400, 0).UTC().Format("2006-01-02")
	}
	if _, err := p.sis.rodar("", "usermod", "-e", data, antes["conta"]); err != nil {
		return cmds, err
	}
	if antes["travada"] != "sim" {
		if _, err := p.sis.rodar("", "usermod", "-U", antes["conta"]); err != nil {
			return cmds, err
		}
	}
	return cmds, nil
}
