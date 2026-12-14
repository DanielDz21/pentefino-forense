package analysis

import (
	"fmt"
	"io"
	"strings"
	"time"
)

// categoriasExfiltracao reúne achados que sugerem acesso ou retirada de dados.
var categoriasExfiltracao = map[string]bool{"exfiltracao": true, "credenciais": true, "ioc": true, "rede": true}

// ComunicadoANPD gera um rascunho de comunicação de incidente de segurança
// estruturado conforme o art. 6º da Resolução CD/ANPD nº 15/2024, preenchido
// com o que a coleta permite afirmar. Campos que dependem do negócio ficam marcados.
func (r *Resultado) ComunicadoANPD(w io.Writer) error {
	m := r.Coleta
	b := &strings.Builder{}
	pr := func(f string, a ...any) { fmt.Fprintf(b, f, a...) }
	preencher := "**[PREENCHER]**"

	var relevantes, exfil []Achado
	var primeiro *time.Time
	for i := range r.Achados {
		a := r.Achados[i]
		if a.Severidade >= Alta {
			relevantes = append(relevantes, a)
			if a.Horario != nil && (primeiro == nil || a.Horario.Before(*primeiro)) {
				primeiro = a.Horario
			}
		}
		if a.Severidade >= Media && categoriasExfiltracao[a.Categoria] {
			exfil = append(exfil, a)
		}
	}

	pr("# Rascunho: comunicação de incidente de segurança à ANPD\n\n")
	pr("> **Rascunho gerado automaticamente pelo %s em %s UTC.** Ele reúne os fatos técnicos da coleta forense e organiza os campos da comunicação conforme o art. 6º da Resolução CD/ANPD nº 15/2024. **Não envie sem a revisão do encarregado (DPO) e da área jurídica.** A comunicação oficial é feita pelo formulário eletrônico da ANPD. Os campos marcados %s dependem de informações do negócio que a coleta não tem.\n\n",
		r.Ferramenta, r.GeradoEm.Format("2006-01-02 15:04"), preencher)

	pr("## Prazos\n\n")
	pr("- **ANPD:** 3 dias úteis contados do conhecimento de que o incidente afetou dados pessoais (art. 6º). Agentes de pequeno porte têm prazo em dobro.\n")
	pr("- **Titulares:** 3 dias úteis, em linguagem simples e, quando possível, de forma direta e individual (art. 9º).\n")
	pr("- **Complementação:** as informações podem ser complementadas, de forma fundamentada, em até 20 dias úteis após a comunicação.\n")
	pr("- **Registro do incidente:** obrigatório mesmo se não houver comunicação, guardado por no mínimo 5 anos (art. 10).\n\n")

	pr("## 1. Identificação\n\n")
	pr("| Campo | Conteúdo |\n|---|---|\n")
	pr("| Controlador | %s |\n| Encarregado (nome e contato) | %s |\n| Operador envolvido, se houver | %s |\n", preencher, preencher, preencher)
	pr("| Número interno do incidente | %s |\n\n", m.CaseID)

	pr("## 2. Datas\n\n")
	pr("| Campo | Conteúdo |\n|---|---|\n")
	pr("| Data e hora do conhecimento do incidente | %s |\n", preencher)
	if primeiro != nil {
		pr("| Data provável da ocorrência | A partir de **%s UTC** (indício mais antigo de severidade alta na coleta; confirmar) |\n", primeiro.Format("2006-01-02 15:04"))
	} else {
		pr("| Data provável da ocorrência | %s (a coleta não trouxe horário confiável para os indícios) |\n", preencher)
	}
	pr("| Coleta de evidências | %s a %s UTC, por %s, ferramenta %s |\n", m.Started.Format("2006-01-02 15:04"), m.Finished.Format("15:04"), m.Examiner, r.Ferramenta)
	pr("| Motivo de eventual demora na comunicação | %s |\n\n", preencher)

	pr("## 3. Descrição do incidente\n\n")
	pr("**Sistemas afetados (identificados nesta coleta):** equipamento `%s` (%s/%s)", m.Hostname, m.OS, m.Arch)
	if ifs, ok := r.Host["interfaces"].([]any); ok {
		var ips []string
		for _, it := range ifs {
			if mp, ok := it.(map[string]any); ok {
				if addrs, ok := mp["enderecos"].([]any); ok {
					for _, a := range addrs {
						s := fmt.Sprint(a)
						if !strings.HasPrefix(s, "127.") && !strings.HasPrefix(s, "::1") && !strings.HasPrefix(s, "fe80") {
							ips = append(ips, s)
						}
					}
				}
			}
		}
		if len(ips) > 0 {
			pr(", endereços %s", strings.Join(ips, ", "))
		}
	}
	pr(". Outros sistemas afetados: %s\n\n", preencher)
	pr("**Avaliação técnica preliminar:** %s\n\n", r.Veredito)
	if len(relevantes) == 0 {
		pr("A análise automática não encontrou indícios de severidade alta ou crítica neste equipamento.\n\n")
	} else {
		pr("**Indícios técnicos encontrados (severidade alta ou crítica):**\n\n")
		for _, a := range relevantes {
			tec := ""
			if a.Tecnica != "" {
				tec = fmt.Sprintf(" (MITRE ATT&CK %s)", a.Tecnica)
			}
			quando := ""
			if a.Horario != nil {
				quando = " em " + a.Horario.Format("2006-01-02 15:04") + " UTC"
			}
			pr("- %s%s%s.\n", a.Titulo, tec, quando)
		}
		pr("\n")
	}
	if r.Windows != nil && r.Windows.Alcance != nil && r.Windows.Alcance.Arquivos > 0 {
		x := r.Windows.Alcance
		antes := ""
		if !x.InicioNoDiario {
			antes = " ou antes"
		}
		pr("**Indisponibilidade de dados (indício de cifragem em massa):** o diário do sistema de arquivos deste equipamento registra %d arquivos, em %d pastas, que passaram a ter a extensão `%s` entre **%s UTC**%s e **%s UTC**.",
			x.Arquivos, x.Pastas, x.Extensao, x.Inicio.Format("2006-01-02 15:04"), antes, x.Fim.Format("2006-01-02 15:04"))
		if len(x.Usuarios) > 0 {
			pr(" Perfis de usuário atingidos: %s.", strings.Join(x.Usuarios, ", "))
		}
		if len(x.PastasAtingidas) > 0 {
			var ps []string
			for i, p := range x.PastasAtingidas {
				if i == 5 {
					break
				}
				ps = append(ps, fmt.Sprintf("`%s` (%d)", p.Nome, p.Arquivos))
			}
			pr(" Pastas mais atingidas: %s.", strings.Join(ps, "; "))
		}
		pr(" Fonte: `usn.csv` da análise. O número é o piso do que foi atingido neste equipamento; não cobre compartilhamentos de rede nem outras máquinas. Use a lista de pastas para levantar quais dados pessoais estavam nelas (item 4). Cifragem não prova, sozinha, que os dados foram copiados para fora.\n\n")
	}
	pr("**Causa principal, se identificável:** %s\n\n", preencher)

	pr("## 4. Dados pessoais e titulares afetados\n\n")
	if len(exfil) > 0 {
		pr("**Indícios na coleta que podem indicar acesso, roubo de credenciais ou retirada de dados** (exigem confirmação):\n\n")
		for _, a := range exfil {
			pr("- %s\n", a.Titulo)
		}
		pr("\n")
		var soma int64
		var n int
		for _, a := range exfil {
			if strings.HasPrefix(a.Regra, "win.srum.") && r.Windows != nil && r.Windows.Rede != nil {
				for _, p := range r.Windows.Rede.Programas {
					if a.Chave == "srum|"+strings.ToLower(p.Programa) {
						soma += p.Enviados
						n++
					}
				}
			}
		}
		if n > 0 {
			u := r.Windows.Rede
			pr("**Volume enviado pela rede pelos programas apontados acima:** %s, somando %d programa(s), segundo o monitor de uso de recursos do Windows (SRUM, `uso_de_rede.csv`), que cobre de %s a %s UTC. É o teto do que pode ter saído por esses programas neste equipamento, não a medida do que saiu de dados pessoais: o registro não diz o conteúdo nem o destino.\n\n",
				tamanhoLegivel(soma), n, u.Inicio.Format("2006-01-02 15:04"), u.Fim.Format("2006-01-02 15:04"))
		}
	} else {
		pr("A coleta não trouxe indício direto de retirada de dados. Isso **não descarta** acesso a dados pessoais: verifique logs de aplicação, banco de dados, proxy e firewall.\n\n")
	}
	pr("| Campo | Conteúdo |\n|---|---|\n")
	pr("| Natureza e categoria dos dados pessoais afetados | %s |\n", preencher)
	pr("| Número de titulares afetados | %s |\n", preencher)
	pr("| Titulares crianças, adolescentes ou idosos | %s |\n", preencher)
	pr("| Total de titulares cujos dados são tratados nas atividades afetadas | %s |\n\n", preencher)
	pr("**Critérios de risco ou dano relevante (art. 5º).** O incidente deve ser comunicado se puder afetar significativamente interesses e direitos fundamentais dos titulares **e** envolver ao menos um dos itens abaixo:\n\n")
	for _, c := range []string{"Dados pessoais sensíveis", "Dados de crianças, adolescentes ou idosos", "Dados financeiros", "Dados de autenticação em sistemas",
		"Dados protegidos por sigilo legal, judicial ou profissional", "Dados em larga escala"} {
		marca := " "
		if c == "Dados de autenticação em sistemas" {
			for _, a := range exfil {
				if a.Categoria == "credenciais" {
					marca = "x"
				}
			}
		}
		pr("- [%s] %s\n", marca, c)
	}
	pr("\n")

	pr("## 5. Medidas\n\n")
	pr("**Medidas técnicas e de segurança que já protegiam os dados antes do incidente:** %s\n\n", preencher)
	pr("**Medidas já adotadas:**\n\n")
	pr("- Coleta forense de triagem do equipamento `%s`, com hash SHA-256 de cada evidência e registro de cadeia de custódia (NIST SP 800-86, ISO/IEC 27037). Integridade da coleta verificada: %s.\n", m.Hostname, simNao(r.Integro))
	pr("- %s\n\n", preencher)
	pr("**Medidas previstas para reverter ou mitigar os efeitos:**\n\n")
	vistas := map[string]bool{}
	for _, a := range relevantes {
		if !vistas[a.Recomendacao] {
			vistas[a.Recomendacao] = true
			pr("- %s\n", a.Recomendacao)
		}
	}
	pr("- %s\n\n", preencher)

	pr("## 6. Riscos e possíveis impactos aos titulares\n\n%s\n\n", preencher)

	pr("## 7. Comunicação aos titulares (art. 9º)\n\n")
	pr("Deve conter: natureza e categoria dos dados, medidas de segurança, riscos e impactos, motivos de eventual demora, medidas de reversão ou mitigação, data do conhecimento e contato para informações. Use linguagem simples.\n\n%s\n\n", preencher)

	pr("---\n\nEvidências de apoio: pacote `%s` (caso %s), relatório de triagem e linha do tempo gerados pela mesma análise.\n", r.Arquivo, m.CaseID)
	_, err := io.WriteString(w, b.String())
	return err
}

func simNao(v bool) string {
	if v {
		return "sim"
	}
	return "NÃO"
}
