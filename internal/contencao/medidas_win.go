package contencao

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Este arquivo monta os comandos do Windows (PowerShell). Não tem restrição
// de compilação para que os testes rodem em qualquer sistema.

const grupoRegras = "Pentefino contencao"

type platWindows struct{ sis sistema }

func (p *platWindows) ps(script string) (string, error) {
	out, err := p.sis.rodar("", "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	return strings.TrimSpace(out), err
}

// faixasFora devolve, para uma família de endereços, as faixas que cobrem
// tudo menos os endereços mantidos. No Firewall do Windows a regra de
// bloqueio vence a de permissão; por isso o isolamento é um bloqueio de
// "todo o resto", e não uma permissão para a equipe.
func faixasFora(manter []netip.Addr, v6 bool) []string {
	ini, fim := netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255")
	if v6 {
		ini, fim = netip.MustParseAddr("::"), netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
	}
	var fs []string
	atual, acabou := ini, false
	for _, a := range manter { // já vem em ordem
		if a.Is6() != v6 {
			continue
		}
		if atual.Less(a) {
			fs = append(fs, atual.String()+"-"+a.Prev().String())
		}
		if a == fim {
			acabou = true
			break
		}
		atual = a.Next()
	}
	if !acabou {
		fs = append(fs, atual.String()+"-"+fim.String())
	}
	return fs
}

func aspas(itens []string) string {
	q := make([]string, len(itens))
	for i, s := range itens {
		q[i] = "'" + strings.ReplaceAll(s, "'", "''") + "'"
	}
	return "@(" + strings.Join(q, ",") + ")"
}

func (p *platWindows) isolar(manter []netip.Addr) (medida, error) {
	n, err := p.ps("@(Get-NetFirewallRule -Group '" + grupoRegras + "' -ErrorAction SilentlyContinue).Count")
	if err != nil {
		return medida{}, fmt.Errorf("não consegui consultar o Firewall do Windows: %w", err)
	}
	if n != "0" && n != "" {
		return medida{}, errors.New("a rede desta máquina já está isolada por uma contenção anterior: desfaça antes de isolar de novo")
	}
	perfis, err := p.ps("(Get-NetFirewallProfile | ForEach-Object { $_.Name + '=' + $_.Enabled }) -join ';'")
	if err != nil || !strings.Contains(perfis, "=") {
		return medida{}, fmt.Errorf("não consegui ler o estado do Firewall do Windows: %v %s", err, perfis)
	}
	faixas := append(faixasFora(manter, false), faixasFora(manter, true)...)
	script := "$ErrorActionPreference='Stop'; Set-NetFirewallProfile -All -Enabled True; " +
		"New-NetFirewallRule -DisplayName 'Pentefino contencao (entrada)' -Group '" + grupoRegras + "' -Direction Inbound -Action Block -Profile Any -RemoteAddress " + aspas(faixas) + " | Out-Null; " +
		"New-NetFirewallRule -DisplayName 'Pentefino contencao (saida)' -Group '" + grupoRegras + "' -Direction Outbound -Action Block -Profile Any -RemoteAddress " + aspas(faixas) + " | Out-Null"
	return medida{acao: AcaoIsolar, alvo: "só continua alcançável: " + lista(manter),
		antes: map[string]string{"perfis": perfis},
		comandos: []string{"Set-NetFirewallProfile -All -Enabled True",
			"New-NetFirewallRule (grupo \"" + grupoRegras + "\"): bloqueia entrada e saída de todo endereço, menos " + lista(manter)},
		desfazer: comandosLiberar(perfis),
		aplicar: func() error {
			if out, err := p.ps(script); err != nil {
				// Regra pela metade isola sem registro: tira o que entrou.
				_, _ = p.ps("Remove-NetFirewallRule -Group '" + grupoRegras + "' -ErrorAction SilentlyContinue")
				return fmt.Errorf("%w: %s", err, out)
			}
			return nil
		}}, nil
}

func comandosLiberar(perfis string) []string {
	c := []string{"Remove-NetFirewallRule -Group '" + grupoRegras + "'"}
	for _, par := range strings.Split(perfis, ";") {
		nome, estado, ok := strings.Cut(strings.TrimSpace(par), "=")
		if ok && (nome == "Domain" || nome == "Private" || nome == "Public") && estado == "False" {
			c = append(c, "Set-NetFirewallProfile -Name "+nome+" -Enabled False")
		}
	}
	return c
}

func (p *platWindows) liberar(antes map[string]string) ([]string, error) {
	cmds := comandosLiberar(antes["perfis"])
	out, err := p.ps("$ErrorActionPreference='Stop'; " + strings.Join(cmds, "; "))
	if err != nil {
		return cmds, fmt.Errorf("%w: %s", err, out)
	}
	return cmds, nil
}

func (p *platWindows) bloquearConta(nome string) (medida, error) {
	q := "'" + strings.ReplaceAll(nome, "'", "''") + "'"
	estado, err := p.ps("(Get-LocalUser -Name " + q + " -ErrorAction Stop).Enabled")
	if err != nil || (estado != "True" && estado != "False") {
		return medida{}, fmt.Errorf("a conta local %q não foi encontrada (contas de domínio não são bloqueadas daqui)", nome)
	}
	antes := map[string]string{"conta": nome, "ativa": estado}
	desfazer := []string{"a conta já estava desativada: nada a desfazer"}
	if estado == "True" {
		desfazer = []string{"Enable-LocalUser -Name " + q}
	}
	return medida{acao: AcaoConta, alvo: nome, antes: antes,
		comandos: []string{"Disable-LocalUser -Name " + q + " (sessões já abertas continuam)"},
		desfazer: desfazer,
		aplicar: func() error {
			if out, err := p.ps("$ErrorActionPreference='Stop'; Disable-LocalUser -Name " + q); err != nil {
				return fmt.Errorf("%w: %s", err, out)
			}
			return nil
		}}, nil
}

func (p *platWindows) desbloquearConta(antes map[string]string) ([]string, error) {
	q := "'" + strings.ReplaceAll(antes["conta"], "'", "''") + "'"
	if antes["ativa"] != "True" {
		return []string{"a conta já estava desativada antes da contenção: nada a desfazer"}, nil
	}
	cmds := []string{"Enable-LocalUser -Name " + q}
	if out, err := p.ps("$ErrorActionPreference='Stop'; " + cmds[0]); err != nil {
		return cmds, fmt.Errorf("%w: %s", err, out)
	}
	return cmds, nil
}
