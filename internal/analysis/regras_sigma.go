package analysis

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/evtx"
	"github.com/DanielDz21/pentefino-forense/internal/sigma"
)

// ResumoSigma descreve a avaliação das regras Sigma sobre os logs.
type ResumoSigma struct {
	Pacote      string   `json:"pacote"`
	Regras      int      `json:"regras"`
	Recusadas   int      `json:"regras_recusadas"`
	Arquivos    []string `json:"arquivos_evtx"`
	Eventos     int      `json:"eventos_lidos"`
	Corrompidos int      `json:"registros_corrompidos"`
	Deteccoes   int      `json:"deteccoes"`
}

// campos mostrados na evidência, em ordem de prioridade.
var camposEvidencia = []string{
	"Image", "CommandLine", "ParentImage", "ParentCommandLine", "TargetFilename", "TargetObject", "Details",
	"ImageLoaded", "TargetImage", "SourceImage", "DestinationIp", "DestinationPort", "DestinationHostname", "QueryName",
	"PipeName", "ScriptBlockText", "Payload", "ServiceName", "ImagePath", "TaskName", "TargetUserName", "TargetDomainName",
	"SubjectUserName", "IpAddress", "WorkstationName", "LogonType", "ProcessName", "User",
}

var nivelSigma = map[string]Severidade{"critical": Critica, "high": Alta, "medium": Media, "low": Baixa, "informational": Info}

var taticaCategoria = map[string]string{
	"execution": "execucao", "persistence": "persistencia", "privilege-escalation": "privilegio",
	"defense-evasion": "evasao", "credential-access": "credenciais", "discovery": "descoberta",
	"lateral-movement": "movimento_lateral", "collection": "coleta", "command-and-control": "rede",
	"exfiltration": "exfiltracao", "impact": "impacto", "initial-access": "acesso_inicial",
	"resource-development": "preparacao", "reconnaissance": "reconhecimento",
}

type deteccao struct {
	regra    *sigma.Regra
	qtd      int
	primeiro time.Time
	ultimo   time.Time
	evs      []Evidencia
	maquinas map[string]bool
}

// regrasSigma lê todos os .evtx da coleta e aplica as regras Sigma.
func regrasSigma(c *Coleta, conj *sigma.Conjunto) ([]Achado, []Evento, ResumoSigma, []string) {
	res := ResumoSigma{Pacote: conj.Versao, Regras: len(conj.Regras), Recusadas: len(conj.Recusadas)}
	var avisos []string
	dets := map[*sigma.Regra]*deteccao{}
	var linha []Evento
	for _, ent := range c.Manifest.Entries {
		arq := ent.File
		if arq == "" || !strings.EqualFold(path.Ext(arq), ".evtx") {
			continue
		}
		ra, tam, fechar, err := c.AbrirAleatorio(arq)
		if err != nil {
			avisos = append(avisos, fmt.Sprintf("EVTX %s não pôde ser aberto: %v", arq, err))
			continue
		}
		res.Arquivos = append(res.Arquivos, arq)
		st, err := evtx.Ler(ra, tam, func(e evtx.Evento) error {
			conj.Avaliar(sigma.DeEvento(&e), func(r *sigma.Regra) {
				d := dets[r]
				if d == nil {
					d = &deteccao{regra: r, maquinas: map[string]bool{}}
					dets[r] = d
				}
				d.qtd++
				if d.primeiro.IsZero() || e.Horario.Before(d.primeiro) {
					d.primeiro = e.Horario
				}
				if e.Horario.After(d.ultimo) {
					d.ultimo = e.Horario
				}
				d.maquinas[e.Computador] = true
				if len(d.evs) < 10 {
					d.evs = append(d.evs, Evidencia{Arquivo: arq, Trecho: resumoEvento(&e)})
				}
				if len(linha) < 5000 && nivelSigma[r.Nivel] >= Media {
					linha = append(linha, Evento{Horario: e.Horario, Fonte: "Sigma", Tipo: "detecção " + nivelSigma[r.Nivel].String(),
						Descricao: r.Titulo + " | " + resumir(resumoEvento(&e), 300), Arquivo: arq, Destaque: true, Nivel: nivelSigma[r.Nivel].String(),
						Campos: campos("regra", r.Titulo, "regra_id", r.ID, "maquina", e.Computador)})
				}
			})
			return nil
		})
		fechar()
		res.Eventos += st.Registros
		res.Corrompidos += st.RegistrosComErro
		if err != nil {
			avisos = append(avisos, fmt.Sprintf("EVTX %s lido parcialmente: %v", arq, err))
		}
		if st.ChunksInvalidos > 0 || st.RegistrosComErro > 0 {
			avisos = append(avisos, fmt.Sprintf("EVTX %s: %d blocos inválidos e %d registros corrompidos foram ignorados.", arq, st.ChunksInvalidos, st.RegistrosComErro))
		}
	}
	var as []Achado
	for _, d := range dets {
		res.Deteccoes += d.qtd
		as = append(as, achadoSigma(d))
	}
	sort.Slice(as, func(i, j int) bool { return as[i].Regra < as[j].Regra })
	return as, linha, res, avisos
}

func achadoSigma(d *deteccao) Achado {
	r := d.regra
	sev, ok := nivelSigma[r.Nivel]
	if !ok {
		sev = Media
	}
	cat := "sigma"
	for _, t := range r.Taticas() {
		if c, ok := taticaCategoria[t]; ok {
			cat = c
			break
		}
	}
	tec := ""
	if ts := r.Tecnicas(); len(ts) > 0 {
		tec = ts[0]
	}
	titulo := "Sigma: " + r.Titulo
	if d.qtd > 1 {
		titulo += fmt.Sprintf(" (%d eventos)", d.qtd)
	}
	expl := r.Descricao
	if expl == "" {
		expl = r.Titulo
	}
	periodo := d.primeiro.Format("02/01/2006 15:04:05")
	if d.qtd > 1 && !d.ultimo.Equal(d.primeiro) {
		periodo += " a " + d.ultimo.Format("02/01/2006 15:04:05")
	}
	expl += fmt.Sprintf(" [Detecção pela regra Sigma %q (nível %s), em eventos de %s UTC.]", r.Titulo, r.Nivel, periodo)
	rec := "Confirme no log original se a atividade é legítima (usuário, processo pai, horário) e, se não for, trate como incidente."
	if len(r.FalsosPos) > 0 && !(len(r.FalsosPos) == 1 && strings.EqualFold(r.FalsosPos[0], "unknown")) {
		rec += " Falsos positivos conhecidos: " + strings.Join(r.FalsosPos, "; ") + "."
	}
	a := novo("sigma."+r.ID, sev, cat, tec, titulo, expl, rec)
	a.Sigma = &FonteSigma{ID: r.ID, Autor: r.Autor, Arquivo: r.Arquivo, Nivel: r.Nivel, Status: r.Status,
		Tecnicas: r.Tecnicas(), Referencias: r.Referencias, Ocorrencias: d.qtd,
		Licenca: "Detection Rule License 1.1 (https://github.com/SigmaHQ/Detection-Rule-License)"}
	a.Evidencias = d.evs
	a = a.em(d.primeiro).chave("sigma|" + r.ID)
	return a
}

// resumoEvento descreve um evento numa linha: horário, ID, canal e campos principais.
func resumoEvento(e *evtx.Evento) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s EventID %d (%s) em %s", e.Horario.UTC().Format("2006-01-02 15:04:05Z"), e.EventID, e.Canal, e.Computador)
	n := 0
	for _, k := range camposEvidencia {
		if v := strings.TrimSpace(e.Dados[k]); v != "" && v != "-" {
			fmt.Fprintf(&sb, " | %s=%s", k, resumir(v, 240))
			if n++; n == 6 {
				break
			}
		}
	}
	if n == 0 {
		ks := make([]string, 0, len(e.Dados))
		for k := range e.Dados {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			if v := strings.TrimSpace(e.Dados[k]); v != "" {
				fmt.Fprintf(&sb, " | %s=%s", k, resumir(v, 160))
				if n++; n == 5 {
					break
				}
			}
		}
	}
	return sb.String()
}
