package analysis

import (
	"encoding/csv"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Evento é uma linha da linha do tempo unificada.
type Evento struct {
	Horario   time.Time `json:"horario_utc"`
	Fonte     string    `json:"fonte"`
	Tipo      string    `json:"tipo"`
	Descricao string    `json:"descricao"`
	Arquivo   string    `json:"arquivo"`
	Destaque  bool      `json:"destaque"`        // ligado a um achado médio ou mais grave
	Nivel     string    `json:"nivel,omitempty"` // severidade do achado ou da detecção, quando houver
	// Campos traz, quando a fonte os tem, os dados já separados (usuario,
	// processo, pid, ppid, comando, caminho, sha256, url, destino, ip,
	// terminal, navegador, regra, tecnica), usados nas exportações.
	Campos map[string]string `json:"-"`
}

// campos monta o mapa de um evento, deixando de fora os valores vazios.
func campos(pares ...string) map[string]string {
	m := map[string]string{}
	for i := 0; i+1 < len(pares); i += 2 {
		if v := strings.TrimSpace(pares[i+1]); v != "" && v != "0" {
			m[pares[i]] = v
		}
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

func itoa(n int) string { return strconv.Itoa(n) }

// LinhaDoTempo reúne horários de processos, eventos, arquivos e logs.
func LinhaDoTempo(c *Coleta, achados []Achado) []Evento {
	var ev []Evento
	ultimo := -1
	add := func(t time.Time, fonte, tipo, desc, arq string) {
		ultimo = -1
		if t.IsZero() || t.Year() < 1990 {
			return
		}
		ev = append(ev, Evento{Horario: t, Fonte: fonte, Tipo: tipo, Descricao: resumir(desc, 400), Arquivo: arq})
		ultimo = len(ev) - 1
	}
	// com acrescenta os campos separados ao evento que o add acabou de criar.
	com := func(m map[string]string) {
		if ultimo >= 0 {
			ev[ultimo].Campos = m
		}
		ultimo = -1
	}

	if c.SO() == "windows" {
		for _, r := range c.CSV("processos/processos.csv") {
			add(tempo(r["Inicio"]), "processos", "início de processo", r["Nome"]+" (PID "+r["PID"]+") "+r["LinhaDeComando"], "processos/processos.csv")
			com(campos("processo", r["Nome"], "pid", r["PID"], "ppid", r["PPID"], "comando", r["LinhaDeComando"], "caminho", r["Caminho"], "sha256", r["SHA256"]))
		}
		for _, r := range c.CSV("logs/eventos_chave.csv") {
			add(tempo(r["HorarioUTC"]), "evento "+r["Log"], "evento "+r["Id"], r["Mensagem"], "logs/eventos_chave.csv")
		}
		for _, r := range c.CSV("persistencia/tarefas_detalhe.csv") {
			add(tempo(r["UltimaExecucao"]), "tarefas", "última execução de tarefa", r["Caminho"]+r["Nome"]+" | "+r["Acoes"], "persistencia/tarefas_detalhe.csv")
		}
	} else {
		for _, r := range c.CSV("processos/processos_proc.csv") {
			add(tempo(r["inicio_utc"]), "processos", "início de processo", r["nome"]+" (PID "+r["pid"]+") "+r["cmdline"], "processos/processos_proc.csv")
			com(campos("processo", r["nome"], "pid", r["pid"], "ppid", r["ppid"], "comando", r["cmdline"], "caminho", strings.TrimSuffix(r["exe"], " (deleted)"), "sha256", r["sha256_exe"], "uid", r["uid"]))
		}
		for _, l := range c.Linhas("logs/journal_7d.txt") {
			if m := reJournalTS.FindStringSubmatch(l); m != nil && regexpAuth.MatchString(l) {
				add(tempo(normalizaOffset(m[1])), "journal", "autenticação/privilégio", l[len(m[1]):], "logs/journal_7d.txt")
			}
		}
	}
	for _, r := range c.CSV("arquivos/temporarios.csv") {
		add(tempo(r["mtime_utc"]), "pastas temporárias", "arquivo modificado", r["caminho"], "arquivos/temporarios.csv")
		com(campos("caminho", r["caminho"], "sha256", r["sha256"]))
	}
	for _, e := range c.Manifest.Entries {
		if strings.HasPrefix(e.File, "arquivos/") && !e.SourceMTime.IsZero() {
			tipo := "arquivo coletado modificado"
			if strings.HasSuffix(strings.ToLower(e.File), ".pf") {
				continue // as execuções vêm do conteúdo do Prefetch (até 8 horários por arquivo)
			}
			if n := strings.ToLower(e.File); strings.HasSuffix(n, ".lnk") || strings.HasSuffix(n, "destinations-ms") {
				continue // atalhos e Jump Lists entram como "arquivo ou pasta aberto"
			}
			add(e.SourceMTime, "arquivos", tipo, e.Source, e.File)
			com(campos("caminho", e.Source, "sha256", e.SHA256))
		}
	}
	for _, a := range achados {
		if a.Horario != nil && a.Severidade >= Media {
			ev = append(ev, Evento{Horario: *a.Horario, Fonte: "achado", Tipo: "achado " + a.Severidade.String(), Descricao: a.Titulo, Arquivo: firstEvid(a), Destaque: true, Nivel: a.Severidade.String(),
				Campos: campos("regra", a.Regra, "tecnica", a.Tecnica, "categoria", a.Categoria)})
		}
	}
	// coleta em si, para referência
	add(c.Manifest.Started, "pentefino-forense", "início da coleta", "caso "+c.Manifest.CaseID+" por "+c.Manifest.Examiner, "manifesto.json")
	sort.SliceStable(ev, func(i, j int) bool { return ev[i].Horario.Before(ev[j].Horario) })
	return ev
}

func firstEvid(a Achado) string {
	if len(a.Evidencias) > 0 {
		return a.Evidencias[0].Arquivo
	}
	return ""
}

// normalizaOffset converte "+0000" em "+00:00" para o parser RFC 3339.
func normalizaOffset(s string) string {
	if n := len(s); n > 5 && (s[n-5] == '+' || s[n-5] == '-') && s[n-3] != ':' {
		return s[:n-2] + ":" + s[n-2:]
	}
	return s
}

// EscreverCSV grava a linha do tempo em CSV.
func EscreverLinhaTempoCSV(w io.Writer, ev []Evento) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"horario_utc", "fonte", "tipo", "descricao", "arquivo", "destaque"})
	for _, e := range ev {
		_ = cw.Write([]string{e.Horario.Format(time.RFC3339), e.Fonte, e.Tipo, e.Descricao, e.Arquivo, strconv.FormatBool(e.Destaque)})
	}
	cw.Flush()
	return cw.Error()
}
