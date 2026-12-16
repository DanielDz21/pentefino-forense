package analysis

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/DanielDz21/pentefino-forense/internal/assinatura"
	"github.com/DanielDz21/pentefino-forense/internal/evidence"
	"github.com/DanielDz21/pentefino-forense/internal/pdf"
)

// Relatório técnico em PDF, organizado pelas quatro fases do NIST SP 800-86
// (coleta, exame, análise e relato), com os hashes de todos os artefatos em
// anexo. É o documento para anexar a um laudo ou a um registro de incidente.

// limites do que entra no corpo do PDF; o que passa disso fica nos arquivos
// do relatório (achados.json, linha_do_tempo.csv) e no manifesto do pacote.
const (
	maxEvidenciasLaudo = 4
	maxDestaquesLaudo  = 60
)

// PDF escreve o relatório técnico. "pacote" é o caminho da coleta analisada
// (para o hash do .zip e a assinatura), e pode ser vazio.
func (r *Resultado) PDF(w io.Writer, pacote string) error {
	m := r.Coleta
	utc := func(t interface {
		IsZero() bool
		Format(string) string
	}) string {
		if t.IsZero() {
			return "não registrado"
		}
		return t.Format("02/01/2006 15:04:05") + " UTC"
	}
	d := pdf.Novo()
	d.Titulo = "Relatório técnico de triagem forense: " + m.Hostname
	d.Autor = m.Examiner
	d.Assunto = "Caso " + m.CaseID
	d.Criado = r.GeradoEm
	d.Cabecalho = fmt.Sprintf("Relatório técnico de triagem forense · caso %s · equipamento %s", m.CaseID, m.Hostname)
	d.Rodape = r.Ferramenta + " · gerado em " + r.GeradoEm.UTC().Format("02/01/2006 15:04") + " UTC"

	d.Capa("Relatório técnico de triagem forense", "Organizado pelas fases do NIST SP 800-86: coleta, exame, análise e relato")
	d.Campo("Caso", m.CaseID)
	d.Campo("Equipamento", fmt.Sprintf("%s (%s/%s)", m.Hostname, m.OS, m.Arch))
	d.Campo("Responsável pela coleta", m.Examiner)
	if m.DisparadoPor != "" {
		d.Campo("Disparo remoto", m.DisparadoPor)
	}
	d.Campo("Coleta", utc(m.Started.UTC())+" a "+utc(m.Finished.UTC()))
	d.Campo("Fuso do equipamento", m.LocalTZ)
	d.Campo("Relatório gerado em", utc(r.GeradoEm.UTC()))
	d.Campo("Conclusão da triagem", r.Veredito)
	d.Campo("Nota de risco", fmt.Sprintf("%d de 100 (%s)", r.Risco.Pontuacao, r.Risco.Faixa))
	if m.Notes != "" {
		d.Campo("Observações", m.Notes)
	}
	d.Pular(6)
	d.Nota("Este documento descreve uma triagem: a coleta dirigida de vestígios voláteis e de artefatos selecionados, feita com o equipamento ligado. " +
		"Ele não substitui a imagem forense completa da mídia nem o exame pericial. As conclusões valem para o que foi coletado, no momento da coleta.")

	// ---- 1. Coleta ----
	d.Secao("1. Coleta")
	d.Paragrafo("A coleta foi feita pela ferramenta abaixo, em uma única execução, seguindo a ordem de volatilidade da RFC 3227: primeiro o que se perde mais depressa " +
		"(memória e estado de processos e rede), depois configuração, persistência, registros e arquivos. Cada artefato teve o SHA-256 calculado no momento da gravação e registrado no manifesto.")
	d.Campo("Ferramenta", m.Tool+" "+m.Version)
	d.Campo("SHA-256 da ferramenta", m.ToolSHA256)
	d.Campo("Perfil de coleta", m.Profile)
	if m.ProfileDescription != "" {
		d.Campo("Finalidade do perfil", m.ProfileDescription)
	}
	d.Campo("Conta de execução", m.RunAsUser)
	priv := "sim"
	if !m.Privileged {
		priv = "NÃO: parte dos artefatos exige privilégio administrativo e não foi coletada"
	}
	d.Campo("Privilégio administrativo", priv)
	cont := m.Counts()
	d.Campo("Artefatos", fmt.Sprintf("%d coletados, %d parciais, %d com falha, %d indisponíveis no sistema, %d ignorados (perfil, privilégio ou limite)",
		cont[evidence.StatusOK], cont[evidence.StatusParcial], cont[evidence.StatusFalha], cont[evidence.StatusIndisponivel], cont[evidence.StatusIgnorado]))
	externas := 0
	for _, f := range m.Definicoes {
		if f.Externa {
			externas++
		}
	}
	if externas > 0 {
		d.Campo("Definições da equipe", fmt.Sprintf("%d arquivo(s) de definição além dos embutidos; os hashes estão no manifesto", externas))
	}

	d.Subsecao("Integridade e cadeia de custódia")
	if r.Integro {
		d.Paragrafo("Os hashes de todos os arquivos do pacote foram recalculados nesta análise e conferem com o manifesto gravado na coleta.")
	} else {
		d.Paragrafo("ATENÇÃO: a conferência dos hashes encontrou divergências. O pacote analisado não é idêntico ao que foi coletado, e os resultados devem ser tratados com reserva.")
		for i, dv := range r.Divergencias {
			if i == 20 {
				d.Item(fmt.Sprintf("e mais %d divergência(s)", len(r.Divergencias)-20))
				break
			}
			d.Item(dv)
		}
	}
	if info, err := os.Stat(pacote); pacote != "" && err == nil && !info.IsDir() {
		if soma, tam, err := evidence.HashFile(pacote); err == nil {
			d.Campo("Pacote analisado", fmt.Sprintf("%s (%d bytes)", info.Name(), tam))
			d.Campo("SHA-256 do pacote", soma)
		}
		if v, err := assinatura.Verificar(pacote, nil); err == nil && v.Assinatura != nil {
			a := v.Assinatura
			estado := "válida"
			if !v.AssinaturaOK || !v.HashConfere {
				estado = "INVÁLIDA"
			}
			d.Campo("Assinatura digital", fmt.Sprintf("%s (%s), %s, por %s em %s", a.Algoritmo, estado, "chave "+a.ImpressaoChave, a.Responsavel, utc(a.AssinadoEm.UTC())))
			d.Nota("A assinatura foi conferida com a chave pública que acompanha o pacote. Para confirmar quem assinou, compare a impressão digital da chave com a divulgada pela equipe (pentefino verificar -chave-publica).")
			if v.Carimbo != nil {
				d.Campo("Carimbo do tempo", fmt.Sprintf("RFC 3161, %s, emitido por %s", utc(a.CarimboHorario.UTC()), a.CarimboTSA))
			}
		} else {
			d.Campo("Assinatura digital", "o pacote não está acompanhado de assinatura (.sig)")
		}
	}
	d.Paragrafo("O formulário de cadeia de custódia (cadeia_de_custodia.txt) e o registro da execução (coleta.log) fazem parte do pacote. O Anexo A lista o SHA-256 de cada artefato.")

	// ---- 2. Exame ----
	d.Secao("2. Exame")
	d.Paragrafo("O exame foi feito sobre o pacote selado, nunca sobre o equipamento. Os artefatos foram interpretados por leitores próprios da ferramenta, " +
		"conferidos com ferramentas de referência a cada versão (Eric Zimmerman Tools, python-evtx, Sleuth Kit, ausearch).")
	if r.Sigma != nil {
		d.Item(fmt.Sprintf("Registros de eventos do Windows: %d evento(s) de %d arquivo(s) EVTX, avaliados por %d regra(s) Sigma (%s); %d detecção(ões).",
			r.Sigma.Eventos, len(r.Sigma.Arquivos), r.Sigma.Regras, r.Sigma.Pacote, r.Sigma.Deteccoes))
	}
	if x := r.Windows; x != nil {
		if len(x.Execucoes) > 0 {
			d.Item(fmt.Sprintf("Evidências de execução (Prefetch, Shimcache, Amcache, UserAssist, BAM): %d registro(s) de %d hive(s) e dos arquivos de Prefetch.", len(x.Execucoes), len(x.Hives)))
		}
		if len(x.Recentes) > 0 {
			d.Item(fmt.Sprintf("Arquivos e pastas abertos (atalhos recentes e Jump Lists): %d registro(s).", len(x.Recentes)))
		}
		if len(x.USN) > 0 {
			d.Item(fmt.Sprintf("Diário de alterações do NTFS ($UsnJrnl): %d criação(ões), exclusão(ões) e renomeação(ões) de interesse.", len(x.Mudancas)))
		}
		if x.Rede != nil {
			d.Item(fmt.Sprintf("Uso de rede por programa (SRUM): %d amostra(s) de %d programa(s) e serviço(s), de %s a %s UTC; %s enviados e %s recebidos no total.",
				x.Rede.Amostras, x.Rede.Total, x.Rede.Inicio.Format("2006-01-02 15:04"), x.Rede.Fim.Format("2006-01-02 15:04"), x.Rede.EnviadosLegivel(), x.Rede.RecebidosLegivel()))
		}
		if len(x.USB) > 0 {
			d.Item(fmt.Sprintf("Dispositivos USB de armazenamento já conectados: %d.", len(x.USB)))
		}
	}
	if x := r.Linux; x != nil {
		if len(x.Sessoes) > 0 {
			d.Item(fmt.Sprintf("Sessões (wtmp e btmp): %d login(s) e %d tentativa(s) com falha.", x.Logins, x.LoginsFalhos))
		}
		if x.EventosAudit > 0 {
			d.Item(fmt.Sprintf("Log de auditoria do kernel (auditd): %d evento(s), %d execução(ões) de programa.", x.EventosAudit, len(x.Execucoes)))
		}
		if len(x.Conteineres) > 0 {
			d.Item(fmt.Sprintf("Contêineres inventariados (Docker, Podman e runtime do Kubernetes): %d.", len(x.Conteineres)))
		}
		if x.CamadasGravaveis > 0 {
			d.Item(fmt.Sprintf("Camada gravável de %d contêiner(es): %d arquivo(s) criados ou alterados depois da imagem.", x.CamadasGravaveis, x.ArquivosNasCamadas))
		}
		if k := x.K8s; k != nil {
			if k.AuditoriaPresente {
				d.Item(fmt.Sprintf("Nó de Kubernetes: %d manifesto(s) de pod estático; log de auditoria do servidor da API com %d evento(s) e %d execução(ões) de comando em pod.", k.PodsEstaticos, k.EventosAuditoria, k.ExecucoesEmPod))
			} else {
				d.Item(fmt.Sprintf("Nó de Kubernetes: %d manifesto(s) de pod estático; o log de auditoria do servidor da API não veio na coleta.", k.PodsEstaticos))
			}
		}
	}
	if n := r.Navegadores; n != nil {
		d.Item(fmt.Sprintf("Histórico de navegadores: %d visita(s) e %d download(s) de %d banco(s) de dados.", n.Visitas, n.Downloads, len(n.Bancos)))
	}
	if r.TotalIOCs > 0 {
		d.Item(fmt.Sprintf("Indicadores de comprometimento procurados em todo o pacote: %d.", r.TotalIOCs))
	}
	if r.ArquivoBase != "" {
		d.Item(fmt.Sprintf("Comparação com a linha de base %s: %d mudança(s).", r.ArquivoBase, len(r.Mudancas)))
	}
	d.Item(fmt.Sprintf("Linha do tempo unificada: %d evento(s) com horário, de todas as fontes acima (linha_do_tempo.csv).", len(r.Eventos)))
	if len(r.Avisos) > 0 {
		d.Subsecao("Limitações encontradas no exame")
		for _, a := range r.Avisos {
			d.Item(a)
		}
	}

	// ---- 3. Análise ----
	d.Secao("3. Análise")
	d.Paragrafo(r.Veredito)
	d.Campo("Achados", fmt.Sprintf("%d de severidade crítica, %d alta, %d média, %d baixa, %d informativos",
		r.Contagem["crítica"], r.Contagem["alta"], r.Contagem["média"], r.Contagem["baixa"], r.Contagem["info"]))
	d.Campo("Nota de risco", fmt.Sprintf("%d de 100 (%s)", r.Risco.Pontuacao, r.Risco.Faixa))
	for _, c := range r.Risco.Componentes {
		d.Item(c)
	}
	d.Nota("A nota soma pesos por achado (crítico 35, alto 12, médio 4, baixo 1) e por categoria de ataque distinta, limitada a 100. Serve para ordenar equipamentos, não mede dano.")

	if r.Windows != nil && r.Windows.Alcance != nil {
		x := r.Windows.Alcance
		const f = "2006-01-02 15:04:05"
		if x.Arquivos > 0 {
			d.Subsecao("Alcance da cifragem")
			d.Paragrafo("Medido no diário de alterações do NTFS ($UsnJrnl). São indícios: o número conta só o que o diário ainda guarda e não inclui arquivo regravado sem mudar de nome, nem outras máquinas ou compartilhamentos de rede.")
			d.Campo("Arquivos atingidos", fmt.Sprintf("%d, em %d pasta(s), com a extensão nova %s", x.Arquivos, x.Pastas, x.Extensao))
		} else {
			d.Subsecao("Possível nota de resgate")
			d.Paragrafo("O diário de alterações do NTFS mostra o mesmo arquivo de texto criado em muitas pastas num intervalo curto. A análise não mediu troca de extensão em massa.")
		}
		inicio := x.Inicio.Format(f) + " UTC"
		if !x.InicioNoDiario {
			inicio += " ou antes (o diário começa perto deste horário)"
		}
		d.Campo("Início", inicio)
		d.Campo("Fim", x.Fim.Format(f)+" UTC ("+x.Duracao()+")")
		if len(x.Usuarios) > 0 {
			d.Campo("Perfis atingidos", strings.Join(x.Usuarios, ", "))
		}
		if x.Nota != "" {
			d.Campo("Possível nota", fmt.Sprintf("%s, em %d pasta(s); uma cópia: %s", x.Nota, x.PastasComNota, x.CaminhoNota))
		}
		for _, p := range x.PastasAtingidas {
			d.Item(fmt.Sprintf("%s: %d arquivo(s)", p.Nome, p.Arquivos))
		}
		if r.SombrasApagadas() {
			d.Nota("Há indício de apagamento das cópias de sombra; a recuperação depende dos backups.")
		}
	}

	if h := r.Historia; h != nil {
		d.Subsecao("Sequência dos indícios")
		d.Paragrafo("Os achados de severidade média ou maior, na ordem das datas registradas no equipamento e pela etapa do ataque a que correspondem. É hipótese de trabalho para orientar a resposta, não conclusão sobre autoria.")
		var linhas [][]string
		passos := append(append([]Passo{}, h.Passos...), h.SemData...)
		corte := 0
		if len(passos) > maxDestaquesLaudo {
			corte = len(passos) - maxDestaquesLaudo
			passos = passos[:maxDestaquesLaudo]
		}
		for _, p := range passos {
			quando := "sem data"
			if p.Horario != nil {
				quando = p.Horario.UTC().Format("02/01/2006 15:04:05")
			}
			linhas = append(linhas, []string{quando, p.Fase, resumir(p.Texto, 220)})
		}
		d.Tabela([]pdf.Coluna{{Titulo: "Horário (UTC)", Fracao: 18}, {Titulo: "Etapa", Fracao: 24}, {Titulo: "Indício", Fracao: 58}}, linhas)
		if corte > 0 {
			d.Nota(fmt.Sprintf("Mostrados os %d primeiros; outros %d estão em achados.json.", maxDestaquesLaudo, corte))
		}
		for _, l := range h.Lacunas {
			d.Item(l)
		}
	}

	relevantes, menores := 0, 0
	for _, a := range r.Achados {
		if a.Severidade < Media {
			menores++
			continue
		}
		relevantes++
		titulo := fmt.Sprintf("3.%d [%s] %s", relevantes, strings.ToUpper(a.Severidade.String()), a.Titulo)
		d.Subsecao(titulo)
		d.Paragrafo(a.Explicacao)
		if a.Tecnica != "" {
			d.Campo("MITRE ATT&CK", strings.TrimSpace(a.Tecnica+" "+a.TecnicaNome))
		}
		if a.Horario != nil {
			d.Campo("Horário", utc(a.Horario.UTC()))
		}
		if a.Sigma != nil {
			d.Campo("Regra de detecção", fmt.Sprintf("Sigma %s (id %s), autor: %s, licença %s, %d ocorrência(s)", a.Sigma.Arquivo, a.Sigma.ID, a.Sigma.Autor, a.Sigma.Licenca, a.Sigma.Ocorrencias))
		}
		if a.NaLinhaBase {
			d.Campo("Linha de base", "o item já existia na linha de base")
		}
		for i, e := range a.Evidencias {
			if i == maxEvidenciasLaudo {
				d.Nota(fmt.Sprintf("e mais %d evidência(s), em achados.json.", len(a.Evidencias)-maxEvidenciasLaudo))
				break
			}
			d.Campo("Evidência", e.Arquivo)
			if e.Trecho != "" {
				d.Codigo(resumir(e.Trecho, 600))
			}
		}
		d.Campo("Recomendação", a.Recomendacao)
	}
	if relevantes == 0 {
		d.Paragrafo("Nenhum achado de severidade média ou maior.")
	}
	if menores > 0 {
		d.Nota(fmt.Sprintf("Há ainda %d achado(s) de severidade baixa ou informativa, detalhados em relatorio.html e achados.json.", menores))
	}
	if len(r.Aceitos) > 0 {
		d.Subsecao("Achados aceitos pela equipe")
		d.Paragrafo(fmt.Sprintf("%d achado(s) foram tirados da lista acima e da nota de risco por exceções informadas na análise: itens que a equipe já investigou e considera legítimos.", len(r.Aceitos)))
		for _, ac := range r.Aceitos {
			validade := "sem validade"
			if ac.Validade != "" {
				validade = "válida até " + ac.Validade
			}
			d.Item(fmt.Sprintf("[%s] %s (%s). Motivo: %s. Decidido por %s; %s.", ac.Achado.Severidade, ac.Achado.Titulo, ac.Achado.Regra, ac.Motivo, ac.Autor, validade))
		}
	}
	if rp := r.Reputacao; rp != nil {
		d.Nota(fmt.Sprintf("Reputação de hashes consultada em %s (só os hashes foram enviados): %d consulta(s), %d resposta(s) do cache, %d apontado(s) como malicioso(s).", rp.Fonte, rp.Consultados, rp.DoCache, rp.Maliciosos))
	}

	var destaques []Evento
	for _, e := range r.Eventos {
		if e.Destaque {
			destaques = append(destaques, e)
		}
	}
	if len(destaques) > 0 {
		d.Subsecao("Cronologia dos eventos em destaque")
		corte := 0
		if len(destaques) > maxDestaquesLaudo {
			corte = len(destaques) - maxDestaquesLaudo
			destaques = destaques[corte:]
		}
		var linhas [][]string
		for _, e := range destaques {
			linhas = append(linhas, []string{e.Horario.UTC().Format("02/01/2006 15:04:05"), e.Fonte, e.Tipo, resumir(e.Descricao, 220)})
		}
		d.Tabela([]pdf.Coluna{{Titulo: "Horário (UTC)", Fracao: 17}, {Titulo: "Fonte", Fracao: 12}, {Titulo: "Tipo", Fracao: 17}, {Titulo: "Descrição", Fracao: 54}}, linhas)
		if corte > 0 {
			d.Nota(fmt.Sprintf("Mostrados os %d eventos em destaque mais recentes; outros %d, mais antigos, estão em linha_do_tempo.csv.", maxDestaquesLaudo, corte))
		}
	}

	// ---- 4. Relato ----
	d.Secao("4. Relato")
	d.Paragrafo("Conclusão da triagem: " + r.Veredito)
	if h := r.Historia; h != nil {
		d.Subsecao("Providências imediatas")
		for _, f := range h.FazerAgora {
			d.Item(f)
		}
		if len(h.NaoFazer) > 0 {
			d.Subsecao("O que não fazer")
			for _, f := range h.NaoFazer {
				d.Item(f)
			}
		}
	}
	if relevantes > 0 {
		d.Subsecao("Providências recomendadas")
		visto := map[string]bool{}
		for _, a := range r.Achados {
			if a.Severidade >= Media && a.Recomendacao != "" && !visto[a.Recomendacao] {
				visto[a.Recomendacao] = true
				d.Item(a.Recomendacao)
			}
		}
	}
	d.Subsecao("Alcance e limites deste relatório")
	d.Item("Triagem não é exame completo: só foi examinado o que o perfil de coleta trouxe. A ausência de achado não prova a ausência de comprometimento.")
	d.Item("Os horários são os registrados pelo próprio equipamento, convertidos para UTC. Um relógio errado ou adulterado desloca a cronologia.")
	d.Item("Os achados são indícios produzidos por regras. A confirmação e a atribuição de autoria cabem ao analista ou ao perito, com as evidências citadas.")
	if !m.Privileged {
		d.Item("A coleta rodou sem privilégio administrativo, e por isso ficou parcial.")
	}
	d.Item("O pacote original deve ser preservado sem alteração. Qualquer pessoa pode repetir este exame com \"pentefino verificar\" e \"pentefino analisar\" sobre o mesmo pacote e obter o mesmo resultado.")
	d.Assinatura(m.Examiner, "Responsável pela coleta e por este relatório")

	// ---- Anexo A ----
	d.NovaPagina()
	d.Secao("Anexo A: hashes dos artefatos coletados")
	d.Paragrafo(fmt.Sprintf("SHA-256 de cada arquivo do pacote, como registrado no manifesto (%s) no momento da coleta. Confere com \"sha256sum -c %s\" dentro da pasta da coleta.",
		evidence.ManifestFile, evidence.SumsFile))
	entradas := append([]evidence.Entry(nil), m.Entries...)
	sort.SliceStable(entradas, func(i, j int) bool { return entradas[i].File < entradas[j].File })
	var linhas [][]string
	semArquivo := 0
	for _, e := range entradas {
		if e.File == "" || e.SHA256 == "" {
			semArquivo++
			continue
		}
		linhas = append(linhas, []string{e.File, fmt.Sprint(e.Size), e.SHA256})
	}
	d.Tabela([]pdf.Coluna{{Titulo: "Arquivo no pacote", Fracao: 30}, {Titulo: "Bytes", Fracao: 9, Direita: true}, {Titulo: "SHA-256", Fracao: 61, Mono: true}}, linhas)
	d.Nota(fmt.Sprintf("%d arquivo(s) listado(s). %d artefato(s) do manifesto não geraram arquivo (indisponíveis, ignorados ou com falha).", len(linhas), semArquivo))
	return d.Gravar(w)
}
