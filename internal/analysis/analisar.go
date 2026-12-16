package analysis

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/evidence"
	"github.com/DanielDz21/pentefino-forense/internal/reputacao"
	"github.com/DanielDz21/pentefino-forense/internal/sigma"
)

// Opcoes da análise.
type Opcoes struct {
	Base string // coleta de linha de base (opcional)
	IOC  string // arquivo de indicadores (opcional)
	YARA string // arquivo ou pasta de regras YARA (opcional)

	Sigma    string // pasta com regras Sigma adicionais (opcional)
	SemSigma bool   // não aplicar regras Sigma (nem as embutidas)

	Regras string // pasta com regras de achado da equipe em YAML (opcional)

	// Simbolos é a pasta com perfis de símbolos do kernel do Windows gerados
	// por "pentefino simbolos", para a leitura da imagem de memória (opcional;
	// os embutidos valem sem ela).
	Simbolos string

	Excecoes   string // arquivo de exceções da equipe (opcional)
	HashesBons string // arquivo ou pasta com SHA-256 conhecidos da equipe (opcional)

	// Reputacao é o serviço a consultar pelos hashes dos achados ("virustotal"
	// ou "malwarebazaar"); vazio não consulta nada. Só o hash sai da máquina.
	Reputacao          string
	ReputacaoCache     string          // arquivo de cache; vazio usa o padrão do usuário
	ReputacaoMax       int             // consultas por análise; 0 usa 50
	ReputacaoFonte     reputacao.Fonte // para testes: substitui o serviço
	ReputacaoIntervalo time.Duration   // pausa entre consultas; 0 usa o padrão do serviço

	Agora time.Time // para testes: data de referência da validade das exceções
}

// Resultado completo de uma análise.
type Resultado struct {
	Ferramenta   string             `json:"ferramenta"`
	GeradoEm     time.Time          `json:"gerado_em_utc"`
	Coleta       *evidence.Manifest `json:"-"`
	Arquivo      string             `json:"coleta"`
	Base         *evidence.Manifest `json:"-"`
	ArquivoBase  string             `json:"linha_de_base,omitempty"`
	Integro      bool               `json:"integridade_ok"`
	Divergencias []string           `json:"divergencias,omitempty"`
	Veredito     string             `json:"veredito"`
	Nivel        Severidade         `json:"nivel"`
	Contagem     map[string]int     `json:"contagem_por_severidade"`
	Achados      []Achado           `json:"achados"`
	Mudancas     []Mudanca          `json:"mudancas_linha_de_base,omitempty"`
	Eventos      []Evento           `json:"-"`
	Acessos      []Acesso           `json:"-"` // logons vindos de outras máquinas e tentativas de saída (acessos.csv)
	Avisos       []string           `json:"avisos,omitempty"`
	TotalIOCs    int                `json:"total_iocs,omitempty"`
	Host         map[string]any     `json:"host,omitempty"`
	Sigma        *ResumoSigma       `json:"sigma,omitempty"`
	Windows      *ArtefatosWindows  `json:"artefatos_windows,omitempty"`
	Linux        *ArtefatosLinux    `json:"artefatos_linux,omitempty"`
	Memoria      *ResumoMemoria     `json:"memoria,omitempty"`
	Navegadores  *ResumoNavegacao   `json:"navegadores,omitempty"`
	Downloads    []Navegacao        `json:"downloads,omitempty"`
	Navegacao    []Navegacao        `json:"-"` // visitas e downloads (navegacao.csv)
	Risco        Risco              `json:"risco"`
	Historia     *Historia          `json:"historia,omitempty"`
	Aceitos      []Aceito           `json:"achados_aceitos,omitempty"`
	Reputacao    *ResumoReputacao   `json:"reputacao,omitempty"`
}

// Analisar executa todas as regras sobre a coleta.
func Analisar(caminho string, op Opcoes, versao string) (*Resultado, error) {
	c, err := Abrir(caminho)
	if err != nil {
		return nil, err
	}
	defer c.Fechar()
	r := &Resultado{Ferramenta: "pentefino-forense " + versao, GeradoEm: time.Now().UTC(), Coleta: c.Manifest, Arquivo: filepath.Base(caminho)}
	_ = json.Unmarshal(c.Ler("sistema/host.json"), &r.Host)

	if v, err := evidence.Verify(caminho); err == nil {
		r.Integro = v.OK()
		for _, p := range v.Problems {
			r.Divergencias = append(r.Divergencias, p.File+": "+p.Reason)
		}
	} else {
		r.Avisos = append(r.Avisos, "verificação de integridade falhou: "+err.Error())
	}
	if !r.Integro {
		r.Avisos = append(r.Avisos, "A coleta NÃO está íntegra: as conclusões abaixo podem ter sido afetadas por alteração dos arquivos.")
	}

	var linhaSigma []Evento
	switch c.SO() {
	case "windows":
		r.Achados = regrasWindows(c)
		art, as, linha, av := artefatosWindows(c)
		r.Windows = &art
		r.Achados = append(r.Achados, as...)
		r.Avisos = append(r.Avisos, av...)
		linhaSigma = append(linhaSigma, linha...)
		mem, asMem, avMem := analisarMemoriaWindows(c, op.Simbolos)
		r.Memoria = mem
		r.Achados = append(r.Achados, asMem...)
		r.Avisos = append(r.Avisos, avMem...)
		if !op.SemSigma {
			conj, err := sigma.Embutido()
			if err != nil {
				return nil, fmt.Errorf("pacote Sigma embutido: %w", err)
			}
			if op.Sigma != "" {
				if err := conj.CarregarDiretorio(op.Sigma); err != nil {
					return nil, fmt.Errorf("regras Sigma: %w", err)
				}
			}
			as, linha, res, av := regrasSigma(c, conj)
			r.Achados = append(r.Achados, as...)
			r.Avisos = append(r.Avisos, av...)
			for _, rc := range conj.Recusadas {
				if op.Sigma != "" && strings.HasPrefix(rc.Arquivo, op.Sigma) {
					r.Avisos = append(r.Avisos, "Regra Sigma ignorada: "+rc.Motivo)
				}
			}
			r.Sigma = &res
			linhaSigma = append(linhaSigma, linha...)
		}
	case "linux":
		r.Achados = regrasLinux(c)
		al, as, linha, av := artefatosLinux(c)
		r.Linux = al
		r.Achados = append(r.Achados, as...)
		r.Avisos = append(r.Avisos, av...)
		mem, asMem, avMem := analisarMemoriaLinux(c)
		r.Memoria = mem
		r.Achados = append(r.Achados, asMem...)
		r.Avisos = append(r.Avisos, avMem...)
		linhaSigma = append(linhaSigma, linha...)
	default:
		return nil, fmt.Errorf("sistema %q não suportado na análise", c.SO())
	}
	r.Achados = append(r.Achados, scriptsWeb(c)...)
	nav, resNav, avNav := historicoNavegadores(c)
	r.Avisos = append(r.Avisos, avNav...)
	if resNav != nil {
		r.Navegadores, r.Navegacao = resNav, nav
		for _, n := range nav {
			if n.Tipo == "download" {
				r.Downloads = append(r.Downloads, n)
			}
		}
		var execs []Execucao
		if r.Windows != nil {
			execs = r.Windows.Execucoes
		}
		as, linha := analisarNavegacao(nav, execs)
		r.Achados = append(r.Achados, as...)
		linhaSigma = append(linhaSigma, linha...)
	}
	for _, e := range c.Manifest.Entries {
		if e.Status == evidence.StatusFalha || e.Status == evidence.StatusParcial {
			r.Avisos = append(r.Avisos, fmt.Sprintf("Artefato %s com status %s: %s", e.ArtifactID, e.Status, resumir(e.Error, 160)))
		}
	}
	if c.Manifest.DiscoMontado != "" {
		r.Avisos = append(r.Avisos, "Coleta de disco montado ("+c.Manifest.DiscoMontado+", lido na máquina "+c.Manifest.MaquinaDaColeta+"): não há processos, conexões, sessões nem saída de comandos. A ausência de achados sobre o que estava em execução não significa nada.")
	}
	if !c.Manifest.Privileged {
		r.Avisos = append(r.Avisos, "A coleta foi feita sem privilégio administrativo; vários artefatos não foram coletados.")
	}

	if op.Regras != "" {
		regras, err := CarregarRegrasEquipe(op.Regras)
		if err != nil {
			return nil, fmt.Errorf("regras da equipe:\n%w", err)
		}
		r.Achados = append(r.Achados, AplicarRegrasEquipe(c, regras)...)
	}

	if op.IOC != "" {
		iocs, err := CarregarIOCs(op.IOC)
		if err != nil {
			return nil, fmt.Errorf("lendo IOCs: %w", err)
		}
		r.TotalIOCs = iocs.Total()
		r.Achados = append(r.Achados, regrasIOC(c, iocs)...)
	}
	if op.YARA != "" {
		ys, avisosYARA, err := regrasYARA(c, op.YARA, r.Memoria)
		r.Avisos = append(r.Avisos, avisosYARA...)
		if err != nil {
			r.Avisos = append(r.Avisos, "YARA não executado: "+err.Error())
		}
		r.Achados = append(r.Achados, ys...)
	}

	if op.Base != "" {
		b, err := Abrir(op.Base)
		if err != nil {
			return nil, fmt.Errorf("abrindo linha de base: %w", err)
		}
		defer b.Fechar()
		if b.SO() != c.SO() || !strings.EqualFold(b.Manifest.Hostname, c.Manifest.Hostname) {
			r.Avisos = append(r.Avisos, fmt.Sprintf("A linha de base é de outro equipamento (%s/%s); a comparação pode não fazer sentido.", b.Manifest.Hostname, b.SO()))
		}
		r.Base, r.ArquivoBase = b.Manifest, filepath.Base(op.Base)
		r.Mudancas = Comparar(b, c)
		// Achados que já existiam na máquina saudável perdem prioridade.
		var noBase []Achado
		if b.SO() == "windows" {
			noBase = regrasWindows(b)
		} else {
			noBase = regrasLinux(b)
		}
		existentes := map[string]bool{}
		for _, a := range noBase {
			if a.Chave != "" {
				existentes[a.Chave] = true
			}
		}
		for i := range r.Achados {
			if a := &r.Achados[i]; a.Chave != "" && existentes[a.Chave] {
				a.NaLinhaBase = true
				if a.Severidade > Baixa {
					a.Severidade = Baixa
				}
				a.Explicacao += " Este item já existia na linha de base, por isso teve a prioridade reduzida."
			}
		}
		r.Achados = append(r.Achados, achadosDeMudancas(r.Mudancas)...)
	}

	preencherHashes(r.Achados)
	if op.HashesBons != "" {
		bons, err := reputacao.CarregarLista(op.HashesBons)
		if err != nil {
			return nil, fmt.Errorf("hashes conhecidos: %w", err)
		}
		aplicarHashesBons(r.Achados, bons)
	}
	if op.Reputacao != "" || op.ReputacaoFonte != nil {
		fonte := op.ReputacaoFonte
		if fonte == nil {
			var err error
			if fonte, err = reputacao.Nova(op.Reputacao); err != nil {
				return nil, fmt.Errorf("reputação: %w", err)
			}
		}
		arqCache := op.ReputacaoCache
		if arqCache == "" {
			arqCache = reputacao.CaminhoPadraoDoCache()
		}
		limite := op.ReputacaoMax
		if limite <= 0 {
			limite = 50
		}
		intervalo := op.ReputacaoIntervalo
		if intervalo == 0 && fonte.Nome() == "virustotal" {
			intervalo = 16 * time.Second // a chave gratuita aceita 4 consultas por minuto
		}
		ctx, cancelar := context.WithTimeout(context.Background(), 20*time.Minute)
		resumo, avisos := aplicarReputacao(ctx, r.Achados, fonte, reputacao.AbrirCache(arqCache), limite, intervalo)
		cancelar()
		r.Reputacao = resumo
		r.Avisos = append(r.Avisos, avisos...)
	}
	if op.Excecoes != "" {
		exs, err := CarregarExcecoes(op.Excecoes)
		if err != nil {
			return nil, fmt.Errorf("exceções da equipe:\n%w", err)
		}
		agora := op.Agora
		if agora.IsZero() {
			agora = time.Now()
		}
		var uso UsoExcecoes
		r.Achados, r.Aceitos, uso = AplicarExcecoes(r.Achados, exs, c.Manifest.Hostname, agora)
		for i, vencida := range uso.Vencidas {
			if vencida {
				r.Avisos = append(r.Avisos, fmt.Sprintf("Exceção vencida em %s e não aplicada: regra %s (%s). Renove a validade ou retire-a do arquivo.", exs[i].Validade, exs[i].Regra, exs[i].Motivo))
			}
		}
	}

	if c.SO() == "windows" {
		r.Acessos = acessosWindows(c)
	} else {
		r.Acessos = acessosLinux(c, r.Linux)
	}
	r.Achados = agrupar(r.Achados)
	ordenar(r.Achados)
	r.Eventos = LinhaDoTempo(c, r.Achados)
	if len(linhaSigma) > 0 {
		r.Eventos = append(r.Eventos, linhaSigma...)
		sort.SliceStable(r.Eventos, func(i, j int) bool { return r.Eventos[i].Horario.Before(r.Eventos[j].Horario) })
	}
	r.Contagem = map[string]int{}
	for _, a := range r.Achados {
		r.Contagem[a.Severidade.String()]++
		r.Nivel = max(r.Nivel, a.Severidade)
	}
	r.Veredito = veredito(r.Nivel)
	r.Risco = CalcularRisco(r.Achados, r.Integro)
	r.Historia = MontarHistoria(r)
	return r, nil
}

// horaCSV formata um horário para CSV; vazio se não houver.
func horaCSV(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func veredito(s Severidade) string {
	switch s {
	case Critica:
		return "Comprometimento provável: isole o equipamento da rede e acione o plano de resposta a incidentes."
	case Alta:
		return "Atividade suspeita: investigue os achados de severidade alta com prioridade antes de devolver o equipamento ao uso."
	case Media:
		return "Pontos de atenção: revise os achados; nenhum indício forte de comprometimento foi encontrado."
	default:
		return "Nenhum indício relevante nos artefatos analisados. Isso não garante que o equipamento esteja limpo."
	}
}

// Gravar escreve todos os produtos da análise na pasta indicada.
func (r *Resultado) Gravar(dir string, coleta string) ([]string, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	var gerados []string
	grava := func(nome string, fn func(*os.File) error) error {
		p := filepath.Join(dir, nome)
		f, err := os.Create(p)
		if err != nil {
			return err
		}
		if err := fn(f); err != nil {
			f.Close()
			return err
		}
		gerados = append(gerados, p)
		return f.Close()
	}
	if err := grava("relatorio.html", func(f *os.File) error { return r.HTML(f) }); err != nil {
		return gerados, err
	}
	if err := grava("relatorio_tecnico.pdf", func(f *os.File) error { return r.PDF(f, coleta) }); err != nil {
		return gerados, err
	}
	if err := grava("achados.json", func(f *os.File) error {
		e := json.NewEncoder(f)
		e.SetIndent("", "  ")
		return e.Encode(r)
	}); err != nil {
		return gerados, err
	}
	if err := grava("linha_do_tempo.csv", func(f *os.File) error { return EscreverLinhaTempoCSV(f, r.Eventos) }); err != nil {
		return gerados, err
	}
	if r.Windows != nil && len(r.Windows.Execucoes) > 0 {
		if err := grava("execucoes.csv", func(f *os.File) error {
			w := csv.NewWriter(f)
			_ = w.Write([]string{"horario_utc", "tipo_horario", "fonte", "programa", "caminho", "execucoes", "usuario", "sha1", "detalhe", "arquivo"})
			for _, x := range r.Windows.Execucoes {
				t := ""
				if !x.Horario.IsZero() {
					t = x.Horario.Format(time.RFC3339)
				}
				_ = w.Write([]string{t, x.TipoHorario, x.Fonte, x.Programa, x.Caminho, fmt.Sprint(x.Execucoes), x.Usuario, x.SHA1, x.Detalhe, x.Arquivo})
			}
			w.Flush()
			return w.Error()
		}); err != nil {
			return gerados, err
		}
	}
	if r.Memoria != nil && len(r.Memoria.Processos) > 0 {
		if err := grava("memoria_processos.csv", func(f *os.File) error {
			w := csv.NewWriter(f)
			_ = w.Write([]string{"pid", "ppid", "uid", "nome", "thread_do_kernel", "encerrando", "inicio_s_desde_o_boot", "executavel", "executavel_apagado", "linha_de_comando", "regioes", "regioes_rwx_anonimas", "fora_da_lista", "avisos"})
			for _, p := range r.Memoria.Processos {
				_ = w.Write([]string{fmt.Sprint(p.PID), fmt.Sprint(p.PPID), fmt.Sprint(p.UID), p.Nome, fmt.Sprint(p.DoKernel), fmt.Sprint(p.Encerrando),
					fmt.Sprintf("%.3f", float64(p.InicioNs)/1e9), p.Executavel, fmt.Sprint(p.ExecutavelApagado), p.LinhaDeComando, fmt.Sprint(len(p.Regioes)),
					fmt.Sprint(p.RegioesRWX), fmt.Sprint(p.ForaDaLista), strings.Join(p.Avisos, "; ")})
			}
			w.Flush()
			return w.Error()
		}); err != nil {
			return gerados, err
		}
	}
	if r.Memoria != nil && len(r.Memoria.Modulos) > 0 {
		if err := grava("memoria_modulos.csv", func(f *os.File) error {
			w := csv.NewWriter(f)
			_ = w.Write([]string{"nome", "base", "bytes", "estado", "fora_da_arvore_do_kernel", "sem_assinatura", "carga_forcada", "na_lista_do_kernel", "em_sys_module", "escondido"})
			for _, m := range r.Memoria.Modulos {
				_ = w.Write([]string{m.Nome, fmt.Sprintf("%#x", m.Base), fmt.Sprint(m.Tamanho), m.Estado, fmt.Sprint(m.ForaDaArvore), fmt.Sprint(m.SemAssinatura), fmt.Sprint(m.Forcado),
					fmt.Sprint(m.NaLista), fmt.Sprint(m.NoSysfs), fmt.Sprint(m.Escondido())})
			}
			w.Flush()
			return w.Error()
		}); err != nil {
			return gerados, err
		}
	}
	if r.Memoria != nil && len(r.Memoria.ModulosWin) > 0 {
		if err := grava("memoria_modulos.csv", func(f *os.File) error {
			w := csv.NewWriter(f)
			_ = w.Write([]string{"nome", "caminho", "base", "bytes", "na_lista_do_kernel", "carregado", "escondido", "fora_da_relacao_da_coleta"})
			for _, m := range r.Memoria.ModulosWin {
				_ = w.Write([]string{m.Nome, m.Caminho, fmt.Sprintf("%#x", m.Base), fmt.Sprint(m.Tamanho), fmt.Sprint(m.NaLista), fmt.Sprint(m.Carregado), fmt.Sprint(m.Escondido()), fmt.Sprint(m.ForaDaColeta)})
			}
			w.Flush()
			return w.Error()
		}); err != nil {
			return gerados, err
		}
	}
	if r.Memoria != nil && len(r.Memoria.Soquetes) > 0 {
		if err := grava("memoria_soquetes.csv", func(f *os.File) error {
			w := csv.NewWriter(f)
			_ = w.Write([]string{"pid", "processo", "descritor", "familia", "tipo", "estado", "endereco_local", "porta_local", "endereco_remoto", "porta_remota", "inode", "rede_principal"})
			for _, s := range r.Memoria.Soquetes {
				rede := ""
				if s.RedeConhecida {
					rede = fmt.Sprint(s.RedePrincipal)
				}
				_ = w.Write([]string{fmt.Sprint(s.PID), s.Processo, fmt.Sprint(s.Descritor), s.Familia, s.Tipo, s.Estado, s.Local, fmt.Sprint(s.PortaLocal), s.Remoto, fmt.Sprint(s.PortaRem), fmt.Sprint(s.Inode), rede})
			}
			w.Flush()
			return w.Error()
		}); err != nil {
			return gerados, err
		}
	}
	if r.Memoria != nil && len(r.Memoria.Regioes) > 0 {
		if err := os.MkdirAll(filepath.Join(dir, pastaRegioes), 0o700); err != nil {
			return gerados, err
		}
		for _, reg := range r.Memoria.Regioes {
			// conteúdo possivelmente malicioso: só o dono lê, e sem permissão de execução
			if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(reg.Arquivo)), reg.Conteudo, 0o600); err != nil {
				return gerados, err
			}
		}
		if err := grava("memoria_regioes.csv", func(f *os.File) error {
			w := csv.NewWriter(f)
			_ = w.Write([]string{"pid", "processo", "inicio", "fim", "protecao", "motivo", "arquivo", "sha256", "bytes", "paginas_lidas", "cortada"})
			for _, reg := range r.Memoria.Regioes {
				_ = w.Write([]string{fmt.Sprint(reg.PID), reg.Processo, fmt.Sprintf("%x", reg.Inicio), fmt.Sprintf("%x", reg.Fim), reg.Protecao, reg.Motivo, reg.Arquivo, reg.SHA256,
					fmt.Sprint(reg.Bytes), fmt.Sprint(reg.Paginas), fmt.Sprint(reg.Cortada)})
			}
			w.Flush()
			return w.Error()
		}); err != nil {
			return gerados, err
		}
	}
	if r.Memoria != nil && len(r.Memoria.ProcessosWin) > 0 {
		if err := grava("memoria_processos.csv", func(f *os.File) error {
			w := csv.NewWriter(f)
			_ = w.Write([]string{"pid", "ppid", "nome", "criacao_utc", "saida_utc", "threads", "executavel", "linha_de_comando", "regioes", "regioes_rwx_privadas", "na_lista_do_kernel", "fora_da_lista_da_coleta", "avisos"})
			hora := func(t time.Time) string {
				if t.IsZero() {
					return ""
				}
				return t.Format(time.RFC3339)
			}
			for _, p := range r.Memoria.ProcessosWin {
				_ = w.Write([]string{fmt.Sprint(p.PID), fmt.Sprint(p.PPID), p.Nome, hora(p.Criacao), hora(p.Saida), fmt.Sprint(p.Threads), p.Executavel, p.LinhaDeComando,
					fmt.Sprint(len(p.Regioes)), fmt.Sprint(p.RegioesRWX), fmt.Sprint(p.NaLista), fmt.Sprint(p.ForaDaLista), strings.Join(p.Avisos, "; ")})
			}
			w.Flush()
			return w.Error()
		}); err != nil {
			return gerados, err
		}
	}
	if len(r.Acessos) > 0 {
		if err := grava("acessos.csv", func(f *os.File) error {
			w := csv.NewWriter(f)
			_ = w.Write([]string{"horario_utc", "sentido", "outra_ponta", "estacao", "conta", "protocolo", "sucesso", "fonte", "arquivo"})
			for _, a := range r.Acessos {
				_ = w.Write([]string{horaCSV(a.Horario), a.Sentido, a.Outro, a.Estacao, a.Conta, a.Protocolo, fmt.Sprint(a.Sucesso), a.Fonte, a.Arquivo})
			}
			w.Flush()
			return w.Error()
		}); err != nil {
			return gerados, err
		}
	}
	if r.Linux != nil && len(r.Linux.Sessoes) > 0 {
		if err := grava("sessoes.csv", func(f *os.File) error {
			w := csv.NewWriter(f)
			_ = w.Write([]string{"horario_utc", "tipo", "usuario", "terminal", "origem", "endereco", "pid", "arquivo"})
			for _, s := range r.Linux.Sessoes {
				_ = w.Write([]string{horaCSV(s.Horario), s.Tipo, s.Usuario, s.Terminal, s.Origem, s.Endereco, fmt.Sprint(s.PID), s.Arquivo})
			}
			w.Flush()
			return w.Error()
		}); err != nil {
			return gerados, err
		}
	}
	if r.Linux != nil && len(r.Linux.Execucoes) > 0 {
		if err := grava("auditd_execucoes.csv", func(f *os.File) error {
			w := csv.NewWriter(f)
			_ = w.Write([]string{"horario_utc", "serial", "uid", "auid", "pid", "ppid", "programa", "comando", "pasta", "terminal", "sucesso", "chave_da_regra", "arquivo"})
			for _, x := range r.Linux.Execucoes {
				_ = w.Write([]string{x.Horario.UTC().Format("2006-01-02T15:04:05.000Z"), fmt.Sprint(x.Serial), x.UID, x.AUID, x.PID, x.PPID, x.Programa, x.Comando,
					x.Pasta, x.Terminal, x.Sucesso, x.ChaveRegr, x.Arquivo})
			}
			w.Flush()
			return w.Error()
		}); err != nil {
			return gerados, err
		}
	}
	if len(r.Navegacao) > 0 {
		if err := grava("navegacao.csv", func(f *os.File) error {
			w := csv.NewWriter(f)
			_ = w.Write([]string{"horario_utc", "tipo", "navegador", "usuario", "perfil", "url", "titulo", "destino", "bytes", "estado",
				"origem", "sha256", "sinalizado", "fim_utc", "arquivo"})
			for _, n := range r.Navegacao {
				_ = w.Write([]string{horaCSV(n.Horario), n.Tipo, n.Navegador, n.Usuario, n.Perfil, n.URL, n.Titulo, n.Destino, fmt.Sprint(n.Bytes),
					n.Estado, n.Origem, n.SHA256, n.Sinalizado, horaCSV(n.Fim), n.Arquivo})
			}
			w.Flush()
			return w.Error()
		}); err != nil {
			return gerados, err
		}
	}
	if r.Windows != nil && len(r.Windows.Recentes) > 0 {
		if err := grava("arquivos_recentes.csv", func(f *os.File) error {
			w := csv.NewWriter(f)
			_ = w.Write([]string{"ultimo_uso_utc", "fonte", "usuario", "aplicativo", "destino", "argumentos", "aberturas", "fixado",
				"criacao_alvo_utc", "modificacao_alvo_utc", "tamanho_alvo", "tipo_unidade", "serie_volume", "maquina", "mac", "arquivo"})
			for _, x := range r.Windows.Recentes {
				_ = w.Write([]string{horaCSV(x.Horario), x.Fonte, x.Usuario, x.Aplicativo, x.Destino, x.Argumentos, fmt.Sprint(x.Aberturas),
					fmt.Sprint(x.Fixado), horaCSV(x.CriacaoAlvo), horaCSV(x.ModificacaoAlvo), fmt.Sprint(x.TamanhoAlvo), x.TipoUnidade,
					x.SerieVolume, x.Maquina, x.MAC, x.Arquivo})
			}
			w.Flush()
			return w.Error()
		}); err != nil {
			return gerados, err
		}
	}
	if r.Windows != nil && len(r.Windows.AmostrasRede) > 0 {
		if err := grava("uso_de_rede.csv", func(f *os.File) error {
			w := csv.NewWriter(f)
			_ = w.Write([]string{"horario_utc", "programa", "tipo_programa", "usuario_sid", "bytes_enviados", "bytes_recebidos", "tipo_interface", "interface_luid", "id"})
			for _, x := range r.Windows.AmostrasRede {
				_ = w.Write([]string{x.Horario.Format(time.RFC3339), x.Programa, x.TipoPrograma, x.Usuario, fmt.Sprint(x.Enviados), fmt.Sprint(x.Recebidos),
					x.TipoInterface, fmt.Sprint(x.Interface), fmt.Sprint(x.ID)})
			}
			w.Flush()
			return w.Error()
		}); err != nil {
			return gerados, err
		}
	}
	if r.Windows != nil && len(r.Windows.Mudancas) > 0 {
		if err := grava("usn.csv", func(f *os.File) error {
			w := csv.NewWriter(f)
			_ = w.Write([]string{"horario_utc", "tipo", "caminho", "caminho_anterior", "diretorio", "caminho_completo", "usn", "entrada_mft", "sequencia"})
			for _, m := range r.Windows.Mudancas {
				_ = w.Write([]string{m.Horario.Format(time.RFC3339Nano), m.Tipo, m.Caminho, m.NomeAntigo, fmt.Sprint(m.Diretorio),
					fmt.Sprint(m.Completo), fmt.Sprint(m.USN), fmt.Sprint(m.Entrada), fmt.Sprint(m.Sequencia)})
			}
			w.Flush()
			return w.Error()
		}); err != nil {
			return gerados, err
		}
	}
	if len(r.Mudancas) > 0 {
		if err := grava("mudancas_linha_de_base.csv", func(f *os.File) error {
			w := csv.NewWriter(f)
			_ = w.Write([]string{"categoria", "tipo", "item", "arquivo", "peso"})
			for _, m := range r.Mudancas {
				_ = w.Write([]string{m.Categoria, m.Tipo, m.Item, m.Arquivo, m.Peso.String()})
			}
			w.Flush()
			return w.Error()
		}); err != nil {
			return gerados, err
		}
	}
	var md strings.Builder
	if err := r.ComunicadoANPD(&md); err != nil {
		return gerados, err
	}
	if err := grava("comunicado_anpd_rascunho.md", func(f *os.File) error { _, err := f.WriteString(md.String()); return err }); err != nil {
		return gerados, err
	}
	if err := grava("comunicado_anpd_rascunho.html", func(f *os.File) error {
		return mdParaHTML(f, "Rascunho de comunicação à ANPD: "+r.Coleta.CaseID, md.String())
	}); err != nil {
		return gerados, err
	}
	return gerados, nil
}

// agrupar junta achados repetidos (mesma regra, título e severidade) num só,
// somando as evidências, para o relatório não repetir o mesmo alerta.
func agrupar(as []Achado) []Achado {
	idx := map[string]int{}
	qtd := map[int]int{}
	var out []Achado
	for _, a := range as {
		k := fmt.Sprintf("%s|%s|%d|%v", a.Regra, a.Titulo, a.Severidade, a.NaLinhaBase)
		i, ok := idx[k]
		if !ok {
			idx[k] = len(out)
			out = append(out, a)
			continue
		}
		g := &out[i]
		qtd[i]++
		if len(g.Evidencias) < 25 {
			g.Evidencias = append(g.Evidencias, a.Evidencias...)
		}
		g.Arquivos = append(g.Arquivos, a.Arquivos...)
		g.Hashes = append(g.Hashes, a.Hashes...)
		g.Conhecido = g.Conhecido && a.Conhecido
		g.Malicioso = g.Malicioso || a.Malicioso
		if a.Horario != nil && (g.Horario == nil || a.Horario.Before(*g.Horario)) {
			g.Horario = a.Horario
		}
	}
	for i, n := range qtd {
		out[i].Titulo += fmt.Sprintf(" (%d ocorrências)", n+1)
	}
	return out
}
