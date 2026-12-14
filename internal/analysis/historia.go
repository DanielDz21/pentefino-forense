package analysis

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// A história do incidente põe os achados em ordem e diz, em linguagem comum,
// o que os indícios sugerem que aconteceu e o que fazer. Ela não descobre
// nada novo: reorganiza os achados de severidade média ou maior, pela data e
// pela fase do ataque. É hipótese de trabalho para a triagem, não conclusão
// pericial; por isso cada passo aponta o achado de origem e as lacunas são
// ditas.

// faseAtaque é uma etapa do ataque, na ordem em que costuma acontecer.
type faseAtaque struct {
	ID   string
	Nome string
}

var fasesAtaque = []faseAtaque{
	{"acesso_inicial", "Entrada"},
	{"execucao", "Execução de programas"},
	{"persistencia", "Permanência na máquina"},
	{"privilegio", "Ganho de privilégio"},
	{"evasao", "Ocultação de rastros"},
	{"credenciais", "Senhas e credenciais"},
	{"descoberta", "Reconhecimento do ambiente"},
	{"movimento_lateral", "Movimento para outras máquinas"},
	{"coleta", "Reunião de dados"},
	{"rede", "Comunicação com o atacante"},
	{"exfiltracao", "Saída de dados"},
	{"impacto", "Dano"},
	{"outros", "Outros indícios"},
}

// faseDaTecnica liga a técnica do MITRE ATT&CK à fase. Vale o prefixo mais
// longo: "T1053.003" casa com "T1053".
var faseDaTecnica = map[string]string{
	"T1078": "acesso_inicial", "T1110": "acesso_inicial", "T1133": "acesso_inicial", "T1190": "acesso_inicial", "T1566": "acesso_inicial",
	"T1059": "execucao", "T1204": "execucao", "T1218": "execucao", "T1569": "execucao", "T1620": "execucao", "T1105": "execucao", "T1074": "execucao",
	"T1053": "persistencia", "T1098": "persistencia", "T1136": "persistencia", "T1543": "persistencia", "T1546": "persistencia",
	"T1547": "persistencia", "T1574": "persistencia", "T1505": "persistencia", "T1556": "persistencia",
	"T1548": "privilegio", "T1611": "privilegio", "T1068": "privilegio",
	"T1027": "evasao", "T1036": "evasao", "T1070": "evasao", "T1562": "evasao", "T1014": "evasao", "T1055": "evasao",
	"T1003": "credenciais", "T1552": "credenciais", "T1555": "credenciais",
	"T1021": "movimento_lateral", "T1570": "movimento_lateral",
	"T1560": "coleta", "T1005": "coleta",
	"T1071": "rede", "T1219": "rede", "T1571": "rede", "T1572": "rede", "T1090": "rede",
	"T1567": "exfiltracao", "T1041": "exfiltracao", "T1048": "exfiltracao",
	"T1486": "impacto", "T1490": "impacto", "T1496": "impacto", "T1485": "impacto",
}

// faseDaCategoria é o que vale quando o achado não tem técnica conhecida.
var faseDaCategoria = map[string]string{
	"acesso_inicial": "acesso_inicial", "execucao": "execucao", "persistencia": "persistencia", "privilegio": "privilegio",
	"evasao": "evasao", "credenciais": "credenciais", "descoberta": "descoberta", "movimento_lateral": "movimento_lateral",
	"coleta": "coleta", "rede": "rede", "exfiltracao": "exfiltracao", "impacto": "impacto", "contas": "persistencia",
}

func faseDoAchado(a Achado) string {
	for t := a.Tecnica; t != ""; {
		if f, ok := faseDaTecnica[t]; ok {
			return f
		}
		i := strings.LastIndex(t, ".")
		if i < 0 {
			break
		}
		t = t[:i]
	}
	if f, ok := faseDaCategoria[a.Categoria]; ok {
		return f
	}
	return "outros"
}

// Passo é um indício colocado na história.
type Passo struct {
	Horario    *time.Time `json:"horario_utc,omitempty"`
	Fase       string     `json:"fase"`
	FaseID     string     `json:"fase_id"`
	Texto      string     `json:"texto"`
	Detalhe    string     `json:"detalhe,omitempty"`
	Severidade Severidade `json:"severidade"`
	Regra      string     `json:"regra"`
	Tecnica    string     `json:"tecnica,omitempty"`
}

// Historia é a narrativa do incidente montada a partir dos achados.
type Historia struct {
	Passos     []Passo    `json:"passos"`                // com data, em ordem
	SemData    []Passo    `json:"sem_data,omitempty"`    // indícios sem horário conhecido, pela fase
	Fases      []string   `json:"fases"`                 // fases presentes, na ordem do ataque
	Inicio     *time.Time `json:"inicio_utc,omitempty"`  // primeiro indício datado
	Fim        *time.Time `json:"fim_utc,omitempty"`     // último indício datado
	Lacunas    []string   `json:"lacunas,omitempty"`     // o que a história não consegue dizer
	FazerAgora []string   `json:"fazer_agora,omitempty"` // providências, da mais urgente para a menos
	NaoFazer   []string   `json:"nao_fazer,omitempty"`
}

// MontarHistoria devolve a história do incidente, ou nil quando não há
// achado de severidade média ou maior que seja novidade nesta máquina.
func MontarHistoria(r *Resultado) *Historia {
	nomes, ordem := map[string]string{}, map[string]int{}
	for i, f := range fasesAtaque {
		nomes[f.ID], ordem[f.ID] = f.Nome, i
	}
	h := &Historia{}
	presentes := map[string]bool{}
	for _, a := range r.Achados {
		// O que já existia na linha de base não faz parte deste incidente.
		if a.Severidade < Media || a.NaLinhaBase {
			continue
		}
		f := faseDoAchado(a)
		presentes[f] = true
		p := Passo{Horario: a.Horario, Fase: nomes[f], FaseID: f, Texto: a.Titulo, Severidade: a.Severidade, Regra: a.Regra, Tecnica: a.Tecnica}
		if len(a.Evidencias) > 0 {
			p.Detalhe = strings.Join(strings.Fields(a.Evidencias[0].Trecho), " ")
			if len(p.Detalhe) > 180 {
				p.Detalhe = p.Detalhe[:180] + "…"
			}
		}
		if a.Horario == nil || a.Horario.IsZero() {
			p.Horario = nil
			h.SemData = append(h.SemData, p)
		} else {
			h.Passos = append(h.Passos, p)
		}
	}
	if len(h.Passos) == 0 && len(h.SemData) == 0 {
		return nil
	}
	sort.SliceStable(h.Passos, func(i, j int) bool { return h.Passos[i].Horario.Before(*h.Passos[j].Horario) })
	sort.SliceStable(h.SemData, func(i, j int) bool {
		if a, b := ordem[h.SemData[i].FaseID], ordem[h.SemData[j].FaseID]; a != b {
			return a < b
		}
		return h.SemData[i].Severidade > h.SemData[j].Severidade
	})
	for _, f := range fasesAtaque {
		if presentes[f.ID] {
			h.Fases = append(h.Fases, f.Nome)
		}
	}
	if n := len(h.Passos); n > 0 {
		h.Inicio, h.Fim = h.Passos[0].Horario, h.Passos[n-1].Horario
	}

	// Lacunas: o que os indícios não respondem.
	if !presentes["acesso_inicial"] {
		h.Lacunas = append(h.Lacunas, "Não há indício de como o acesso começou. Os registros podem não cobrir o período, ou a entrada pode ter sido por outra máquina.")
	}
	if n := len(h.SemData); n > 0 {
		h.Lacunas = append(h.Lacunas, fmt.Sprintf("%d indício(s) não têm data conhecida e ficaram fora da ordem dos acontecimentos.", n))
	}
	if r.Coleta != nil && !r.Coleta.Privileged {
		h.Lacunas = append(h.Lacunas, "A coleta foi feita sem privilégio de administrador: parte dos vestígios não pôde ser lida.")
	}
	if !r.Integro {
		h.Lacunas = append(h.Lacunas, "A coleta não está íntegra: arquivos foram alterados depois de coletados, e a história pode estar incompleta ou errada.")
	}
	h.Lacunas = append(h.Lacunas, "A ordem acima é a das datas registradas na máquina. Quem tem controle dela pode alterar datas e apagar registros.")

	h.FazerAgora, h.NaoFazer = providencias(r.Nivel, presentes)
	return h
}

// providencias monta o "o que fazer agora" e o "o que não fazer" pelo nível
// da triagem e pelas fases do ataque que apareceram.
func providencias(nivel Severidade, fases map[string]bool) (fazer, naoFazer []string) {
	if nivel >= Alta {
		fazer = append(fazer,
			"Isole a máquina da rede (tire o cabo ou desligue o Wi-Fi), sem desligá-la.",
			"Guarde o pacote da coleta e o hash dele em lugar seguro, e avise a equipe de segurança ou quem responde por incidentes.")
	} else {
		fazer = append(fazer, "Revise os pontos de atenção com quem administra a máquina: pode haver explicação legítima.")
	}
	if fases["credenciais"] || fases["acesso_inicial"] {
		fazer = append(fazer, "Troque as senhas das contas usadas nesta máquina, a partir de outra máquina, começando pelas de administrador.")
	}
	if fases["persistencia"] {
		fazer = append(fazer, "Remova os mecanismos de permanência listados antes de devolver a máquina ao uso. Só restaurar arquivos não basta: o acesso voltaria.")
	}
	if fases["evasao"] {
		fazer = append(fazer, "Há sinal de que rastros foram apagados ou escondidos: procure cópias dos registros num servidor central de logs.")
	}
	if fases["movimento_lateral"] || fases["rede"] {
		fazer = append(fazer, "Colete também as máquinas com que esta se comunicou (pentefino remoto e pentefino consolidar).")
	}
	if fases["exfiltracao"] || fases["coleta"] {
		fazer = append(fazer, "Avalie com o encarregado de dados se há dado pessoal envolvido. O prazo para comunicar a ANPD e os titulares é de 3 dias úteis; o rascunho está em comunicado_anpd_rascunho.")
	}
	if fases["impacto"] {
		fazer = append(fazer, "Confira as cópias de segurança guardadas fora da rede antes de qualquer restauração, e não negocie resgate sem orientação jurídica e técnica.")
	}
	if nivel >= Alta {
		naoFazer = []string{
			"Não desligue nem reinicie a máquina: o que está na memória se perde.",
			"Não rode antivírus nem programas de limpeza agora: eles apagam vestígios.",
			"Não formate nem reinstale o sistema antes de a investigação terminar.",
			"Não use esta máquina para trocar senhas nem para acessar banco ou e-mail.",
		}
	}
	return fazer, naoFazer
}
