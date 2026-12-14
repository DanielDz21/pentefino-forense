package analysis

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/jumplist"
	"github.com/DanielDz21/pentefino-forense/internal/artefatos/lnk"
	"github.com/DanielDz21/pentefino-forense/internal/artefatos/mft"
	"github.com/DanielDz21/pentefino-forense/internal/artefatos/usn"
)

// ArquivoRecente é um arquivo ou pasta que o usuário abriu, segundo os
// atalhos de Recent e as Jump Lists.
type ArquivoRecente struct {
	Horario         time.Time `json:"ultimo_uso_utc"`
	Fonte           string    `json:"fonte"` // "atalho recente", "Jump List" ou "Jump List personalizada"
	Usuario         string    `json:"usuario,omitempty"`
	Aplicativo      string    `json:"aplicativo,omitempty"`
	Destino         string    `json:"destino"`
	Argumentos      string    `json:"argumentos,omitempty"`
	Aberturas       uint32    `json:"aberturas,omitempty"`
	Fixado          bool      `json:"fixado,omitempty"`
	CriacaoAlvo     time.Time `json:"criacao_alvo_utc"`
	ModificacaoAlvo time.Time `json:"modificacao_alvo_utc"`
	TamanhoAlvo     uint32    `json:"tamanho_alvo,omitempty"`
	TipoUnidade     string    `json:"tipo_unidade,omitempty"`
	SerieVolume     string    `json:"serie_volume,omitempty"`
	Maquina         string    `json:"maquina,omitempty"`
	MAC             string    `json:"mac,omitempty"`
	Arquivo         string    `json:"arquivo"`
}

// MudancaArquivo é uma criação, exclusão ou renomeação tirada do diário USN.
type MudancaArquivo struct {
	Horario    time.Time
	Tipo       string // "criado", "apagado" ou "renomeado"
	Caminho    string
	NomeAntigo string // caminho anterior, nas renomeações
	Diretorio  bool
	Completo   bool // falso se algum diretório do caminho não pôde ser resolvido
	USN        int64
	Entrada    uint64
	Sequencia  uint16
}

// ResumoUSN descreve o que foi lido do diário de alterações do NTFS.
type ResumoUSN struct {
	Arquivo     string    `json:"arquivo"`
	Registros   int       `json:"registros"`
	Criados     int       `json:"criados"`
	Apagados    int       `json:"apagados"`
	Renomeados  int       `json:"renomeados"`
	Inicio      time.Time `json:"inicio_utc"`
	Fim         time.Time `json:"fim_utc"`
	ComMFT      bool      `json:"caminhos_pela_mft"`
	Diretorios  int       `json:"diretorios_conhecidos"`
	SemCaminho  int       `json:"mudancas_sem_caminho_completo"`
	Descartadas int       `json:"mudancas_antigas_descartadas,omitempty"`
}

const (
	maxMudancasUSN    = 1000000 // mudanças mantidas na memória e gravadas em usn.csv (as mais recentes)
	maxUSNNaLinha     = 10000   // mudanças relevantes levadas à linha do tempo (as mais recentes)
	sufixoDiarioUSN   = "$UsnJrnl%3A$J"
	arquivoMFTColeta  = "ntfs/MFT"
	sufixoJumpAuto    = ".automaticdestinations-ms"
	sufixoJumpPersona = ".customdestinations-ms"
)

// extensões de arquivo que interessam na linha do tempo do diário USN:
// programas, scripts, pacotes compactados e imagens de disco.
var reExtRelevante = regexp.MustCompile(`(?i)\.(exe|dll|sys|scr|com|pif|cpl|msi|msp|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|jar|py|lnk|iso|img|vhd|vhdx|zip|rar|7z|cab|tar|gz|kirbi|dmp)$`)

// pastas em que o Windows cria e apaga programas o tempo todo.
var reRuidoUSN = regexp.MustCompile(`(?i)\\windows\\(winsxs|servicing|softwaredistribution|assembly|installer|systemtemp|microsoft\.net|system32\\(driverstore|catroot2?))\\|\\programdata\\microsoft\\windows defender\\|\\\$windows\.~|\\windowsapps\\|\\appdata\\local\\(microsoft\\(edge|onedrive|teams|windowsapps)|google\\chrome|packages)\\`)

// relevanteUSN decide se uma mudança do diário entra na linha do tempo.
func relevanteUSN(m MudancaArquivo) bool {
	if m.Diretorio {
		return false
	}
	c := strings.ToLower(m.Caminho)
	if strings.HasSuffix(c, ".pf") || strings.HasSuffix(c, ".evtx") {
		return m.Tipo == "apagado" // apagar Prefetch ou log de eventos é rastro de limpeza
	}
	if !reExtRelevante.MatchString(c) && !reExtRelevante.MatchString(m.NomeAntigo) {
		return false
	}
	return !reRuidoUSN.MatchString(c)
}

// unidadeDoDiario tira a letra da unidade do caminho do diário USN na coleta
// (arquivos/C/$Extend/... -> C:). A $MFT coletada é a da mesma unidade.
func unidadeDoDiario(arq string) string {
	if p := strings.Split(arq, "/"); len(p) > 2 && len(p[1]) == 1 {
		return p[1] + ":"
	}
	return ""
}

// lerUSN percorre o diário USN da coleta e devolve as criações, exclusões e
// renomeações com o caminho completo, quando a $MFT (ou o próprio diário)
// permite reconstruí-lo.
func lerUSN(c *Coleta, arq string) ([]MudancaArquivo, *ResumoUSN, error) {
	res := &ResumoUSN{Arquivo: arq}
	arvore := mft.NovaArvore()
	if c.Existe(arquivoMFTColeta) {
		if f, err := c.AbrirFluxo(arquivoMFTColeta); err == nil {
			if err := arvore.CarregarDiretorios(f); err == nil {
				res.ComMFT = true
			}
			f.Close()
		}
	}
	f, err := c.AbrirFluxo(arq)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	unidade := unidadeDoDiario(arq)
	type pendente struct {
		m           MudancaArquivo
		pai, antigo uint64
		seqPai      uint16
		seqAntigo   uint16
		nome        string
		nomeAntigo  string
	}
	var pend []pendente
	type nomeVelho struct {
		pai    uint64
		seqPai uint16
		nome   string
	}
	antigos := map[uint64]nomeVelho{}
	st, err := usn.Ler(f, func(r usn.Registro) error {
		if res.Inicio.IsZero() || r.Horario.Before(res.Inicio) {
			res.Inicio = r.Horario
		}
		if r.Horario.After(res.Fim) {
			res.Fim = r.Horario
		}
		if r.Diretorio() && (!res.ComMFT || !arvore.Tem(r.Entrada, r.Sequencia)) {
			arvore.Definir(r.Entrada, r.Sequencia, r.Pai, r.SeqPai, r.Nome)
		}
		if r.Motivo&usn.NomeAntigo != 0 {
			antigos[r.Entrada] = nomeVelho{r.Pai, r.SeqPai, r.Nome}
		}
		if r.Motivo&usn.Fechamento == 0 {
			return nil
		}
		base := MudancaArquivo{Horario: r.Horario, Diretorio: r.Diretorio(), USN: r.USN, Entrada: r.Entrada, Sequencia: r.Sequencia}
		add := func(tipo string, velho *nomeVelho) {
			p := pendente{m: base, pai: r.Pai, seqPai: r.SeqPai, nome: r.Nome}
			p.m.Tipo = tipo
			if velho != nil {
				p.antigo, p.seqAntigo, p.nomeAntigo = velho.pai, velho.seqPai, velho.nome
			}
			pend = append(pend, p)
			if len(pend) > maxMudancasUSN+maxMudancasUSN/5 {
				corte := len(pend) - maxMudancasUSN
				res.Descartadas += corte
				pend = append(pend[:0], pend[corte:]...)
			}
		}
		if r.Motivo&usn.Criacao != 0 {
			res.Criados++
			add("criado", nil)
		}
		if r.Motivo&usn.NomeNovo != 0 {
			if v, ok := antigos[r.Entrada]; ok {
				res.Renomeados++
				add("renomeado", &v)
				delete(antigos, r.Entrada)
			}
		}
		if r.Motivo&usn.Exclusao != 0 {
			res.Apagados++
			add("apagado", nil)
		}
		return nil
	})
	res.Registros = st.Registros
	res.Diretorios = arvore.Diretorios()
	if len(pend) > maxMudancasUSN {
		corte := len(pend) - maxMudancasUSN
		res.Descartadas += corte
		pend = pend[corte:]
	}
	out := make([]MudancaArquivo, len(pend))
	for i, p := range pend {
		dir, ok := arvore.Caminho(p.pai, p.seqPai)
		p.m.Caminho, p.m.Completo = unidade+dir+`\`+p.nome, ok
		if !ok {
			res.SemCaminho++
			p.m.Caminho = dir + `\` + p.nome
		}
		if p.nomeAntigo != "" {
			dirA, okA := arvore.Caminho(p.antigo, p.seqAntigo)
			if okA {
				dirA = unidade + dirA
			}
			p.m.NomeAntigo = dirA + `\` + p.nomeAntigo
		}
		out[i] = p.m
	}
	return out, res, err
}

// semUnidade tira a letra da unidade, o dispositivo ou o GUID do volume do
// início de um caminho do Windows e devolve o resto em minúsculas, para
// comparar caminhos vindos de fontes diferentes.
var rePrefixoVolume = regexp.MustCompile(`(?i)^(?:[a-z]:|\\device\\harddiskvolume\d+|\\volume\{[0-9a-f-]+\}|\\\\\?\\[a-z]:)`)

func semUnidade(p string) string {
	p = strings.ToLower(strings.Trim(p, `" `))
	return rePrefixoVolume.ReplaceAllString(p, "")
}

// artefatosArquivos interpreta o diário USN, os atalhos recentes e as Jump
// Lists da coleta.
func artefatosArquivos(c *Coleta, res *ArtefatosWindows) ([]Achado, []Evento, []string) {
	var as []Achado
	var linha []Evento
	var avisos []string
	ev := func(t time.Time, fonte, tipo, desc, arq string) {
		if !t.IsZero() && t.Year() >= 2000 {
			linha = append(linha, Evento{Horario: t, Fonte: fonte, Tipo: tipo, Descricao: resumir(desc, 400), Arquivo: arq})
		}
	}
	recente := func(r ArquivoRecente) {
		if r.Destino == "" {
			return
		}
		res.Recentes = append(res.Recentes, r)
		desc := r.Destino
		if r.Usuario != "" {
			desc += " (usuário " + r.Usuario
			if r.Aplicativo != "" {
				desc += ", " + r.Aplicativo
			}
			desc += ")"
		}
		ev(r.Horario, r.Fonte, "arquivo ou pasta aberto", desc, r.Arquivo)
	}
	doAtalho := func(r *ArquivoRecente, a *lnk.Atalho) {
		if a == nil {
			return
		}
		if r.Destino == "" {
			r.Destino = a.Destino()
		}
		r.Argumentos, r.CriacaoAlvo, r.ModificacaoAlvo, r.TamanhoAlvo = a.Argumentos, a.CriacaoAlvo, a.ModificacaoAlvo, a.TamanhoAlvo
		r.TipoUnidade, r.SerieVolume = a.TipoUnidade, a.SerieVolume
		if r.Maquina == "" {
			r.Maquina, r.MAC = a.Maquina, a.MAC
		}
	}
	for _, e := range c.Manifest.Entries {
		arq := e.File
		if arq == "" || e.Status == "falha" {
			continue
		}
		nome := strings.ToLower(path.Base(arq))
		switch {
		case strings.HasSuffix(arq, sufixoDiarioUSN):
			ms, resumo, err := lerUSN(c, arq)
			if err != nil {
				avisos = append(avisos, fmt.Sprintf("Diário USN %s lido só em parte: %v", arq, err))
			}
			if resumo == nil {
				continue
			}
			res.USN = append(res.USN, *resumo)
			res.Mudancas = append(res.Mudancas, ms...)
			if !resumo.ComMFT {
				avisos = append(avisos, "A coleta não tem a $MFT: os caminhos do diário USN foram reconstruídos só com o próprio diário e podem vir incompletos (começam com ?\\).")
			}
		case strings.HasSuffix(nome, ".lnk"):
			a, err := lnk.Ler(c.Ler(arq))
			if err != nil {
				avisos = append(avisos, fmt.Sprintf("Atalho %s ignorado: %v", arq, err))
				continue
			}
			r := ArquivoRecente{Horario: e.SourceMTime, Fonte: "atalho recente", Usuario: usuarioDoPerfil(arq), Arquivo: arq}
			doAtalho(&r, a)
			recente(r)
		case strings.HasSuffix(nome, sufixoJumpAuto):
			j, err := jumplist.LerAutomatica(c.Ler(arq))
			if err != nil {
				avisos = append(avisos, fmt.Sprintf("Jump List %s ignorada: %v", arq, err))
				continue
			}
			app := jumplist.Aplicativo(nome)
			if app == "" {
				app = "aplicativo " + jumplist.AppID(nome)
			}
			for _, it := range j.Itens {
				r := ArquivoRecente{Horario: it.UltimoUso, Fonte: "Jump List", Usuario: usuarioDoPerfil(arq), Aplicativo: app,
					Destino: it.Caminho, Aberturas: it.Aberturas, Fixado: it.Fixado, Maquina: it.Maquina, MAC: it.MAC, Arquivo: arq}
				if it.Atalho != nil && (it.Atalho.CaminhoLocal != "" || it.Atalho.Compartilhamento != "") {
					r.Destino = it.Atalho.Destino() // o DestList usa identificadores para pastas conhecidas
				}
				doAtalho(&r, it.Atalho)
				recente(r)
			}
		case strings.HasSuffix(nome, sufixoJumpPersona):
			atalhos, err := jumplist.LerPersonalizada(c.Ler(arq))
			if err != nil {
				continue // arquivos de 24 bytes, só com cabeçalho, são comuns
			}
			app := jumplist.Aplicativo(nome)
			if app == "" {
				app = "aplicativo " + jumplist.AppID(nome)
			}
			for _, a := range atalhos {
				r := ArquivoRecente{Fonte: "Jump List personalizada", Usuario: usuarioDoPerfil(arq), Aplicativo: app, Arquivo: arq}
				doAtalho(&r, a)
				recente(r)
			}
		}
	}
	sort.SliceStable(res.Recentes, func(i, j int) bool { return res.Recentes[i].Horario.After(res.Recentes[j].Horario) })

	// Linha do tempo: só as mudanças relevantes, e só as mais recentes.
	var rel []MudancaArquivo
	for _, m := range res.Mudancas {
		if relevanteUSN(m) {
			rel = append(rel, m)
		}
	}
	if len(rel) > maxUSNNaLinha {
		rel = rel[len(rel)-maxUSNNaLinha:]
	}
	arqUSN := ""
	if len(res.USN) > 0 {
		arqUSN = res.USN[0].Arquivo
	}
	for _, m := range rel {
		desc := m.Caminho
		if m.Tipo == "renomeado" {
			desc = m.NomeAntigo + " -> " + m.Caminho
		}
		ev(m.Horario, "diário USN", "arquivo "+m.Tipo, desc, arqUSN)
	}
	as = append(as, regrasUSN(res, arqUSN)...)
	if len(res.USN) > 0 {
		res.Alcance = medirAlcance(res.Mudancas, res.USN[0].Inicio)
		as = append(as, regraAlcance(res.Alcance, arqUSN)...)
	}
	asDatas, avDatas := regrasDatasAdulteradas(c, unidadeDoDiario(arqUSN))
	as, avisos = append(as, asDatas...), append(avisos, avDatas...)
	return as, linha, avisos
}

// regrasUSN cruza o diário USN com os vestígios de execução: um programa que
// rodou e depois foi apagado do disco.
func regrasUSN(res *ArtefatosWindows, arqUSN string) []Achado {
	if len(res.Mudancas) == 0 || len(res.Execucoes) == 0 {
		return nil
	}
	type exec struct {
		x      Execucao
		fontes map[string]bool
	}
	executados := map[string]*exec{}
	for _, x := range res.Execucoes {
		if x.Fonte == "Shimcache" && !strings.Contains(x.Detalhe, "executado: sim") {
			continue
		}
		if x.Fonte == "Amcache" {
			continue // prova que o arquivo existiu, não que rodou
		}
		k := semUnidade(x.Caminho)
		if !strings.HasPrefix(k, `\`) || !reExtRelevante.MatchString(k) {
			continue
		}
		e := executados[k]
		if e == nil {
			e = &exec{x: x, fontes: map[string]bool{}}
			executados[k] = e
		}
		e.fontes[x.Fonte] = true
		if x.Horario.After(e.x.Horario) {
			e.x.Horario = x.Horario
		}
	}
	var as []Achado
	visto := map[string]bool{}
	for i := len(res.Mudancas) - 1; i >= 0; i-- {
		m := res.Mudancas[i]
		if m.Tipo != "apagado" || m.Diretorio || !m.Completo {
			continue
		}
		k := semUnidade(m.Caminho)
		e := executados[k]
		if e == nil || visto[k] || reRuidoUSN.MatchString(k) || reAtualizacaoMS.MatchString(strings.ToLower(baseNome(k))) {
			continue
		}
		if !e.x.Horario.IsZero() && e.x.Horario.After(m.Horario) {
			continue // executou de novo depois de apagado: o arquivo foi recriado
		}
		visto[k] = true
		var fs []string
		for f := range e.fontes {
			fs = append(fs, f)
		}
		sort.Strings(fs)
		a := novo("win.usn.executado_apagado", Media, "evasao", "T1070.004",
			"Programa executado e depois apagado: "+baseNome(m.Caminho),
			"Há vestígio de execução ("+strings.Join(fs, ", ")+") deste programa, e o diário do NTFS registra que o arquivo foi apagado depois. Invasores costumam apagar as ferramentas depois de usá-las; instaladores e atualizadores também fazem isso.",
			"Verifique o que o programa era (hash no Amcache, nome, pasta) e quem o apagou. Se o conteúdo ainda for necessário, tente recuperar o arquivo a partir da $MFT ou de cópias de sombra.").
			com(arqUSN, fmt.Sprintf("apagado em %s: %s (registro %d-%d da $MFT)", m.Horario.Format("2006-01-02 15:04:05Z"), m.Caminho, m.Entrada, m.Sequencia)).
			com(e.x.Arquivo, fmt.Sprintf("%s: %s em %s (%s)", e.x.Fonte, e.x.Caminho, e.x.Horario.Format("2006-01-02 15:04:05Z"), e.x.TipoHorario))
		as = append(as, a.em(m.Horario).chave("usnexec|"+k))
		if len(as) >= 50 {
			break
		}
	}
	return as
}
