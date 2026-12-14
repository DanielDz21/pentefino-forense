package analysis

import (
	"sort"
	"strings"
	"time"
)

// Severidade de um achado.
type Severidade int

const (
	Info Severidade = iota
	Baixa
	Media
	Alta
	Critica
)

func (s Severidade) String() string {
	return [...]string{"info", "baixa", "média", "alta", "crítica"}[s]
}

// MarshalText permite serializar a severidade pelo nome.
func (s Severidade) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Evidencia aponta onde, na coleta, está o vestígio.
type Evidencia struct {
	Arquivo string `json:"arquivo"`
	Trecho  string `json:"trecho"`
}

// Achado é um ponto que merece a atenção do analista.
type Achado struct {
	Regra        string      `json:"regra"`
	Severidade   Severidade  `json:"severidade"`
	Titulo       string      `json:"titulo"`
	Explicacao   string      `json:"explicacao"`   // o que significa, em linguagem simples
	Recomendacao string      `json:"recomendacao"` // o que fazer
	Tecnica      string      `json:"tecnica,omitempty"`
	TecnicaNome  string      `json:"tecnica_nome,omitempty"`
	Categoria    string      `json:"categoria"` // persistencia, execucao, rede, contas, evasao, credenciais, exfiltracao, ioc...
	Evidencias   []Evidencia `json:"evidencias"`
	Horario      *time.Time  `json:"horario_utc,omitempty"`
	// Arquivos são os caminhos, na máquina de origem, dos arquivos que o achado
	// aponta como suspeitos. É o que "coletar -amostras" copia.
	Arquivos []string `json:"arquivos_na_maquina,omitempty"`
	// Hashes são os SHA-256 que aparecem nas evidências. Conhecido: todos
	// constam na lista de hashes da equipe. Malicioso: um serviço de
	// reputação apontou algum deles como malware.
	Hashes      []string    `json:"hashes,omitempty"`
	Conhecido   bool        `json:"arquivo_conhecido,omitempty"`
	Malicioso   bool        `json:"reputacao_maliciosa,omitempty"`
	Chave       string      `json:"-"` // identifica o item para comparação com a linha de base
	NaLinhaBase bool        `json:"presente_na_linha_de_base,omitempty"`
	NovoNaBase  bool        `json:"novo_desde_linha_de_base,omitempty"`
	Sigma       *FonteSigma `json:"sigma,omitempty"`
}

// FonteSigma identifica a regra Sigma que gerou o achado. Autor e caminho da
// regra são mantidos em toda saída, como exige a Detection Rule License 1.1.
type FonteSigma struct {
	ID          string   `json:"id"`
	Autor       string   `json:"autor"`
	Arquivo     string   `json:"regra"`
	Nivel       string   `json:"nivel"`
	Status      string   `json:"status"`
	Tecnicas    []string `json:"tecnicas_attack,omitempty"`
	Referencias []string `json:"referencias,omitempty"`
	Ocorrencias int      `json:"ocorrencias"`
	Licenca     string   `json:"licenca"`
}

// URL do ATT&CK para a técnica.
func (a Achado) URLTecnica() string {
	if a.Tecnica == "" {
		return ""
	}
	id := a.Tecnica
	for i, ch := range id {
		if ch == '.' {
			return "https://attack.mitre.org/techniques/" + id[:i] + "/" + id[i+1:] + "/"
		}
	}
	return "https://attack.mitre.org/techniques/" + id + "/"
}

// ordenar coloca os achados do mais grave para o menos grave.
func ordenar(as []Achado) {
	sort.SliceStable(as, func(i, j int) bool {
		if as[i].Severidade != as[j].Severidade {
			return as[i].Severidade > as[j].Severidade
		}
		return as[i].Titulo < as[j].Titulo
	})
}

// tecnicas traz o nome em português das técnicas ATT&CK usadas nas regras.
var tecnicas = map[string]string{
	"T1003":     "Extração de credenciais do sistema",
	"T1003.001": "Extração de credenciais da memória do LSASS",
	"T1027":     "Ofuscação de comandos ou arquivos",
	"T1036":     "Disfarce (masquerading)",
	"T1014":     "Rootkit",
	"T1053.003": "Tarefa agendada: cron",
	"T1053.005": "Tarefa agendada do Windows",
	"T1055":     "Injeção de código em processo",
	"T1059.001": "Execução via PowerShell",
	"T1059.004": "Execução via shell Unix",
	"T1070.001": "Limpeza de logs de eventos do Windows",
	"T1070.003": "Limpeza do histórico de comandos",
	"T1070.004": "Remoção de arquivos para apagar rastros",
	"T1070.006": "Adulteração das datas de arquivos (timestomping)",
	"T1071":     "Comunicação por protocolo de aplicação (C2)",
	"T1074.001": "Preparação de ferramentas e dados no disco local",
	"T1078":     "Uso de contas válidas",
	"T1098":     "Manipulação de contas",
	"T1098.004": "Chaves SSH autorizadas",
	"T1105":     "Transferência de ferramentas para a máquina",
	"T1110":     "Força bruta de senhas",
	"T1136.001": "Criação de conta local",
	"T1218":     "Execução por binários assinados do sistema (LOLBins)",
	"T1204.002": "Execução de arquivo malicioso pelo usuário",
	"T1219":     "Software de acesso remoto",
	"T1486":     "Dados cifrados para causar impacto (ransomware)",
	"T1490":     "Inibição da recuperação do sistema",
	"T1496":     "Sequestro de recursos (mineração)",
	"T1543.002": "Serviço systemd",
	"T1543.003": "Serviço do Windows",
	"T1546.003": "Assinatura de eventos WMI",
	"T1546.004": "Arquivos de inicialização do shell",
	"T1546.010": "AppInit DLLs",
	"T1546.012": "Image File Execution Options",
	"T1547.001": "Chaves Run e pasta Inicializar",
	"T1547.004": "Winlogon (Shell e Userinit)",
	"T1547.005": "Pacote de segurança do LSA",
	"T1548.001": "Bits SUID e SGID",
	"T1556.002": "Filtro de senha (DLL no LSA)",
	"T1569.002": "Execução como serviço (PsExec)",
	"T1571":     "Porta não padrão",
	"T1560":     "Compactação de dados coletados",
	"T1562.001": "Desativação ou alteração de defesas",
	"T1041":     "Exfiltração pelo canal de comando e controle",
	"T1048":     "Exfiltração por protocolo alternativo",
	"T1567":     "Exfiltração para serviço web",
	"T1572":     "Tunelamento de protocolo",
	"T1574.006": "Sequestro do carregador dinâmico (LD_PRELOAD)",
	"T1620":     "Carregamento reflexivo de código (sem arquivo)",
}

func novo(regra string, sev Severidade, cat, tecnica, titulo, explicacao, recomendacao string) Achado {
	return Achado{Regra: regra, Severidade: sev, Categoria: cat, Tecnica: tecnica, TecnicaNome: tecnicas[tecnica],
		Titulo: titulo, Explicacao: explicacao, Recomendacao: recomendacao}
}

func (a Achado) com(arquivo, trecho string) Achado {
	if len(trecho) > 600 {
		trecho = trecho[:600] + "…"
	}
	a.Evidencias = append(a.Evidencias, Evidencia{Arquivo: arquivo, Trecho: trecho})
	return a
}

// arq registra arquivos da máquina que o achado aponta como suspeitos.
func (a Achado) arq(caminhos ...string) Achado {
	for _, p := range caminhos {
		if p != "" {
			a.Arquivos = append(a.Arquivos, p)
		}
	}
	return a
}

// hash registra o SHA-256 de um arquivo que o achado aponta, quando ele não
// aparece no texto das evidências.
func (a Achado) hash(hs ...string) Achado {
	for _, h := range hs {
		if len(h) == 64 {
			a.Hashes = append(a.Hashes, strings.ToLower(h))
		}
	}
	return a
}

func (a Achado) em(t time.Time) Achado {
	if !t.IsZero() {
		t = t.UTC()
		a.Horario = &t
	}
	return a
}

func (a Achado) chave(k string) Achado {
	a.Chave = k
	return a
}
