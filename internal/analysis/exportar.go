package analysis

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/mft"
)

// Exportações da linha do tempo para outras ferramentas:
//
//	timesketch  JSON Lines com message, datetime e timestamp_desc
//	ecs         NDJSON no Elastic Common Schema (Elastic, OpenSearch, Wazuh)
//	ecs-bulk    o mesmo, com as linhas de ação da API _bulk
//	l2tcsv      CSV de super linha do tempo do log2timeline (Timeline Explorer, planilhas)
//	bodyfile    datas do sistema de arquivos no formato do Sleuth Kit (mactime)

// FormatosExportacao lista os formatos aceitos, com o nome do arquivo gerado.
var FormatosExportacao = map[string]string{
	"timesketch": "timesketch.jsonl",
	"ecs":        "ecs.ndjson",
	"ecs-bulk":   "ecs_bulk.ndjson",
	"l2tcsv":     "linha_do_tempo_l2t.csv",
	"bodyfile":   "bodyfile.txt",
}

// versaoECS é a versão do Elastic Common Schema que os campos seguem.
const versaoECS = "8.11.0"

// IndiceECS é o índice usado nas linhas de ação do formato ecs-bulk.
const IndiceECS = "pentefino-forense"

// Exportar grava os formatos pedidos na pasta e devolve os arquivos criados.
// O bodyfile sai da coleta (c); os demais, da linha do tempo do resultado.
func (r *Resultado) Exportar(c *Coleta, formatos []string, dir string) ([]string, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	sort.Strings(formatos)
	var gerados []string
	for _, f := range formatos {
		nome, ok := FormatosExportacao[f]
		if !ok {
			return gerados, fmt.Errorf("formato de exportação desconhecido: %q", f)
		}
		p := filepath.Join(dir, nome)
		arq, err := os.Create(p)
		if err != nil {
			return gerados, err
		}
		w := bufio.NewWriterSize(arq, 1<<20)
		switch f {
		case "timesketch":
			err = r.exportarTimesketch(w)
		case "ecs":
			err = r.exportarECS(w, false)
		case "ecs-bulk":
			err = r.exportarECS(w, true)
		case "l2tcsv":
			err = r.exportarL2T(w)
		case "bodyfile":
			var n int
			if n, err = exportarBodyfile(c, w); err == nil && n == 0 {
				err = errSemBodyfile
			}
		}
		if e := w.Flush(); err == nil {
			err = e
		}
		if e := arq.Close(); err == nil {
			err = e
		}
		if err == errSemBodyfile {
			os.Remove(p)
			r.Avisos = append(r.Avisos, "bodyfile não exportado: a coleta não traz a $MFT (Windows) nem arquivos/bodyfile.txt (Linux); use o perfil completo")
			continue
		}
		if err != nil {
			os.Remove(p)
			return gerados, fmt.Errorf("%s: %w", f, err)
		}
		gerados = append(gerados, p)
	}
	return gerados, nil
}

var errSemBodyfile = fmt.Errorf("sem dados para o bodyfile")

// tipoDeDado classifica o evento para o data_type do Timesketch e o dataset do ECS.
func tipoDeDado(e Evento) string {
	f, t := strings.ToLower(e.Fonte), strings.ToLower(e.Tipo)
	switch {
	case f == "achado" || f == "sigma" || t == "comando suspeito":
		return "alerta"
	case f == "processos" || strings.Contains(t, "execu") || f == "prefetch" || f == "auditd" && e.Campos["comando"] != "":
		return "processo"
	case f == "wtmp" || f == "btmp" || strings.Contains(t, "login") || strings.Contains(t, "autentica") || strings.Contains(t, "sessão"):
		return "autenticacao"
	case f == "navegador":
		return "navegador"
	case strings.HasPrefix(f, "evento ") || f == "journal":
		return "log"
	case f == "docker":
		return "conteiner"
	case f == "pentefino-forense":
		return "coleta"
	case strings.Contains(t, "arquivo") || f == "arquivos" || strings.Contains(f, "usn") || strings.Contains(f, "atalho") || strings.Contains(f, "jump list"):
		return "arquivo"
	case strings.Contains(f, "registro") || strings.Contains(t, "serviço") || strings.Contains(t, "tarefa") || strings.Contains(f, "usb"):
		return "sistema"
	}
	return "outro"
}

func (r *Resultado) exportarTimesketch(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, e := range r.Eventos {
		d := map[string]any{
			"message":        e.Descricao,
			"datetime":       e.Horario.UTC().Format("2006-01-02T15:04:05.000000+00:00"),
			"timestamp_desc": e.Tipo,
			"data_type":      "pentefino:" + tipoDeDado(e),
			"source_short":   e.Fonte,
			"hostname":       r.Coleta.Hostname,
			"caso":           r.Coleta.CaseID,
			"arquivo_coleta": e.Arquivo,
		}
		if e.Nivel != "" {
			d["severidade"] = e.Nivel
		}
		if e.Destaque {
			d["tag"] = []string{"pentefino-destaque"}
		}
		for k, v := range e.Campos {
			d[k] = v
		}
		if err := enc.Encode(d); err != nil {
			return err
		}
	}
	return nil
}

// severidadeECS converte a severidade em número (event.severity).
var severidadeECS = map[string]int{"info": 1, "baixa": 2, "média": 3, "alta": 4, "crítica": 5}

// documentoECS monta o documento de um evento no Elastic Common Schema.
func (r *Resultado) documentoECS(e Evento) map[string]any {
	tipo := tipoDeDado(e)
	ev := map[string]any{"kind": "event", "module": "pentefino-forense", "dataset": "pentefino." + tipo, "action": e.Tipo, "provider": e.Fonte}
	switch tipo {
	case "alerta":
		ev["kind"] = "alert"
		ev["category"], ev["type"] = []string{"intrusion_detection"}, []string{"indicator"}
	case "processo":
		ev["category"], ev["type"] = []string{"process"}, []string{"start"}
	case "autenticacao":
		ev["category"], ev["type"] = []string{"authentication"}, []string{"info"}
		if strings.Contains(e.Tipo, "falha") || e.Campos["resultado"] == "failed" {
			ev["outcome"] = "failure"
		} else if e.Tipo == "login" || e.Campos["resultado"] == "success" {
			ev["outcome"] = "success"
		}
	case "navegador":
		ev["category"], ev["type"] = []string{"web"}, []string{"access"}
	case "arquivo":
		ev["category"], ev["type"] = []string{"file"}, []string{"info"}
	case "sistema":
		ev["category"], ev["type"] = []string{"configuration"}, []string{"info"}
	}
	if n, ok := severidadeECS[e.Nivel]; ok {
		ev["severity"] = n
	}
	osTipo := r.Coleta.OS
	d := map[string]any{
		"@timestamp": e.Horario.UTC().Format("2006-01-02T15:04:05.000Z"),
		"message":    e.Descricao,
		"ecs":        map[string]any{"version": versaoECS},
		"event":      ev,
		"host":       map[string]any{"name": r.Coleta.Hostname, "hostname": r.Coleta.Hostname, "os": map[string]any{"type": osTipo}, "architecture": r.Coleta.Arch},
		"observer":   map[string]any{"vendor": "pentefino-forense", "product": "pentefino-forense", "version": r.Coleta.Version, "type": "forensic-collector"},
		"labels":     map[string]any{"caso": r.Coleta.CaseID, "responsavel": r.Coleta.Examiner, "destaque": strconv.FormatBool(e.Destaque)},
		"log":        map[string]any{"file": map[string]any{"path": e.Arquivo}},
	}
	c := e.Campos
	proc := map[string]any{}
	if v := c["processo"]; v != "" {
		proc["name"] = v
	}
	if v := c["comando"]; v != "" {
		proc["command_line"] = v
	}
	if n, err := strconv.ParseInt(c["pid"], 10, 64); err == nil && n > 0 {
		proc["pid"] = n
	}
	if n, err := strconv.ParseInt(c["ppid"], 10, 64); err == nil && n > 0 {
		proc["parent"] = map[string]any{"pid": n}
	}
	if tipo == "processo" || tipo == "alerta" && c["comando"] != "" {
		if v := c["caminho"]; v != "" {
			proc["executable"] = v
		}
		if v := c["sha256"]; v != "" {
			proc["hash"] = map[string]any{"sha256": strings.ToLower(v)}
		}
	} else if v := c["caminho"]; v != "" {
		arq := map[string]any{"path": v}
		if h := c["sha256"]; h != "" {
			arq["hash"] = map[string]any{"sha256": strings.ToLower(h)}
		}
		d["file"] = arq
	}
	if len(proc) > 0 {
		d["process"] = proc
	}
	usr := map[string]any{}
	if v := c["usuario"]; v != "" {
		usr["name"] = v
	}
	if v := c["uid"]; v != "" {
		usr["id"] = v
	}
	if len(usr) > 0 {
		d["user"] = usr
	}
	if ip := net.ParseIP(c["ip"]); ip != nil && !ip.IsUnspecified() {
		d["source"] = map[string]any{"ip": ip.String()}
	}
	if v := c["url"]; v != "" {
		d["url"] = map[string]any{"original": v}
		if tipo == "navegador" && c["destino"] != "" {
			arq := map[string]any{"path": c["destino"]}
			if h := c["sha256"]; h != "" {
				arq["hash"] = map[string]any{"sha256": strings.ToLower(h)}
			}
			d["file"] = arq
		}
	}
	if v := c["navegador"]; v != "" {
		d["user_agent"] = map[string]any{"name": v}
	}
	if v := c["regra"]; v != "" {
		regra := map[string]any{"name": v}
		if id := c["regra_id"]; id != "" {
			regra["id"] = id
		}
		d["rule"] = regra
	}
	if v := c["tecnica"]; v != "" {
		d["threat"] = map[string]any{"framework": "MITRE ATT&CK", "technique": map[string]any{"id": []string{v}}}
	}
	return d
}

func (r *Resultado) exportarECS(w io.Writer, bulk bool) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, e := range r.Eventos {
		if bulk {
			if _, err := io.WriteString(w, `{"index":{"_index":"`+IndiceECS+`"}}`+"\n"); err != nil {
				return err
			}
		}
		if err := enc.Encode(r.documentoECS(e)); err != nil {
			return err
		}
	}
	return nil
}

// exportarL2T grava o CSV de 17 colunas do log2timeline (l2tcsv).
func (r *Resultado) exportarL2T(w io.Writer) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"date", "time", "timezone", "MACB", "source", "sourcetype", "type", "user", "host", "short", "desc", "version", "filename", "inode", "notes", "format", "extra"})
	for _, e := range r.Eventos {
		t := e.Horario.UTC()
		macb := "...."
		switch {
		case strings.Contains(e.Tipo, "modificado"):
			macb = "M..."
		case strings.Contains(e.Tipo, "criado") || strings.Contains(e.Tipo, "criação"):
			macb = "...B"
		case strings.Contains(e.Tipo, "aberto") || strings.Contains(e.Tipo, "acess"):
			macb = ".A.."
		}
		usuario := e.Campos["usuario"]
		if usuario == "" {
			usuario = "-"
		}
		notas := "-"
		if e.Nivel != "" {
			notas = "severidade " + e.Nivel
		}
		var extra []string
		chaves := make([]string, 0, len(e.Campos))
		for k := range e.Campos {
			chaves = append(chaves, k)
		}
		sort.Strings(chaves)
		for _, k := range chaves {
			extra = append(extra, k+": "+e.Campos[k])
		}
		ex := strings.Join(extra, "; ")
		if ex == "" {
			ex = "-"
		}
		_ = cw.Write([]string{t.Format("01/02/2006"), t.Format("15:04:05"), "UTC", macb, strings.ToUpper(tipoDeDado(e)), e.Fonte, e.Tipo, usuario,
			r.Coleta.Hostname, resumir(e.Descricao, 80), e.Descricao, "2", e.Arquivo, "-", notas, "pentefino-forense", ex})
	}
	cw.Flush()
	return cw.Error()
}

// exportarBodyfile grava as datas do sistema de arquivos no formato body 3.x
// do Sleuth Kit. No Linux é o bodyfile da própria coleta; no Windows é
// montado a partir da $MFT. Devolve o número de linhas.
func exportarBodyfile(c *Coleta, w io.Writer) (int, error) {
	n := 0
	for _, arq := range c.Arquivos("arquivos/bodyfile*.txt") {
		f, err := c.AbrirFluxo(arq)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			if strings.Count(sc.Text(), "|") >= 10 {
				if _, err := io.WriteString(w, sc.Text()+"\n"); err != nil {
					f.Close()
					return n, err
				}
				n++
			}
		}
		f.Close()
	}
	const arqMFT = "ntfs/MFT"
	if !c.Existe(arqMFT) {
		return n, nil
	}
	// Duas passagens. A primeira monta a árvore de diretórios e guarda o que
	// está em registros de extensão: o nome longo e o tamanho dos arquivos com
	// muitos atributos (vários nomes, conteúdo fragmentado). A segunda escreve
	// uma linha por arquivo.
	type nomeExt struct {
		pai    uint64
		seqPai uint16
		nome   string
	}
	arvore := mft.NovaArvore()
	nomes := map[uint64]nomeExt{}
	type tamExt struct {
		tam       uint64
		principal bool
	}
	tamanhos := map[uint64]tamExt{}
	f, err := c.AbrirFluxo(arqMFT)
	if err != nil {
		return n, err
	}
	err = mft.PercorrerTudo(f, func(x mft.Registro) error {
		arvore.Registrar(x)
		if !x.Extensao {
			return nil
		}
		if x.Nome != "" && !x.NomeDOS {
			nomes[x.Entrada] = nomeExt{x.Pai, x.SeqPai, x.Nome}
		}
		// o fluxo principal vale mais que um fluxo com nome (WofCompressedData, Zone.Identifier)
		if t, ok := tamanhos[x.Entrada]; x.TemDados && (!ok || x.Principal && !t.principal) {
			tamanhos[x.Entrada] = tamExt{x.Tamanho, x.Principal}
		}
		return nil
	})
	f.Close()
	if err != nil {
		return n, err
	}
	if f, err = c.AbrirFluxo(arqMFT); err != nil {
		return n, err
	}
	defer f.Close()
	unix := func(t time.Time) int64 {
		if t.IsZero() {
			return 0
		}
		return t.Unix()
	}
	err = mft.PercorrerTudo(f, func(x mft.Registro) error {
		if x.Extensao || x.Criacao.IsZero() && x.Modificacao.IsZero() {
			return nil
		}
		if e, ok := nomes[x.Entrada]; ok && (x.Nome == "" || x.NomeDOS) {
			x.Pai, x.SeqPai, x.Nome = e.pai, e.seqPai, e.nome
		}
		if x.Nome == "" {
			return nil
		}
		if t, ok := tamanhos[x.Entrada]; ok && (!x.TemDados || t.principal && !x.Principal) {
			x.Tamanho = t.tam
		}
		pasta, _ := arvore.Caminho(x.Pai, x.SeqPai)
		caminho := "C:" + strings.ReplaceAll(strings.TrimRight(pasta, `\`)+`\`+x.Nome, `\`, "/")
		if x.Entrada == 5 {
			caminho = "C:/"
		}
		caminho = strings.NewReplacer("|", "_", "\n", " ", "\r", " ").Replace(caminho)
		modo := "r/rrwxrwxrwx"
		if x.Diretorio {
			modo = "d/drwxrwxrwx"
		}
		if !x.EmUso {
			caminho += " (deleted)"
		}
		_, err := fmt.Fprintf(w, "0|%s|%d-%d|%s|0|0|%d|%d|%d|%d|%d\n", caminho, x.Entrada, x.Sequencia, modo, x.Tamanho,
			unix(x.Acesso), unix(x.Modificacao), unix(x.MudancaMFT), unix(x.Criacao))
		n++
		return err
	})
	return n, err
}
