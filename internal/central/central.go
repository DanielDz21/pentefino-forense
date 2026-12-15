// Pacote central é o "pentefino central": um processo que fica na máquina da
// equipe e trata sozinho cada pacote que chega, por pasta vigiada ou por
// HTTP: confere o selo, decifra, analisa, atualiza o consolidado e o índice,
// e avisa a equipe. Não cria lógica de análise: encadeia o que já existe.
//
// Tudo o que chega é dado de terceiros, possivelmente hostil. Nada recebido
// é executado, os nomes são saneados, e o pacote de amostras (arquivos
// possivelmente maliciosos) nunca é decifrado aqui.
package central

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"filippo.io/age"

	"github.com/DanielDz21/pentefino-forense/internal/analysis"
	"github.com/DanielDz21/pentefino-forense/internal/assinatura"
	"github.com/DanielDz21/pentefino-forense/internal/cifra"
	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

// Config da central.
type Config struct {
	Pasta  string // raiz: entrada/, pacotes/, saida/, quarentena/, bases/, estado.jsonl
	Versao string

	Analise       analysis.Opcoes   // regras, exceções, hashes, IOC... (Base é escolhida por máquina)
	Identidades   []age.Identity    // chave privada de cifragem, para abrir pacotes .age
	ChavePublica  ed25519.PublicKey // se informada, só aceita pacote assinado por ela
	Espera        time.Duration     // quanto os arquivos de um pacote precisam ficar parados antes de serem tratados
	Intervalo     time.Duration     // entre varreduras da pasta de entrada
	SemConsolidar bool              // não refazer o consolidado a cada pacote
	Aviso         *Aviso            // webhook; nil não avisa
	Log           func(string, ...any)
	Agora         func() time.Time // para testes
}

// Registro é uma linha do estado: o que aconteceu com um pacote.
type Registro struct {
	Quando    time.Time `json:"quando_utc"`
	Arquivo   string    `json:"arquivo"`
	SHA256    string    `json:"sha256"`
	Resultado string    `json:"resultado"` // analisado | quarentena | repetido | amostras | erro
	Motivo    string    `json:"motivo,omitempty"`
	Host      string    `json:"host,omitempty"`
	Caso      string    `json:"caso,omitempty"`
	SO        string    `json:"so,omitempty"`
	Coletado  time.Time `json:"coletado_em_utc,omitempty"`
	Veredito  string    `json:"veredito,omitempty"`
	Nivel     string    `json:"nivel,omitempty"`
	Risco     int       `json:"risco,omitempty"`
	Achados   int       `json:"achados,omitempty"`
	Relatorio string    `json:"relatorio,omitempty"` // relativo a saida/
	Assinado  string    `json:"assinatura,omitempty"`
	Base      string    `json:"linha_de_base,omitempty"`
}

const (
	ResAnalisado  = "analisado"
	ResQuarentena = "quarentena"
	ResRepetido   = "repetido"
	ResAmostras   = "amostras"
	ResErro       = "erro"
)

// Central guarda o estado em memória e serializa o tratamento dos pacotes.
type Central struct {
	cfg Config

	mu        sync.Mutex   // um pacote por vez
	entradaMu sync.Mutex   // protege a pasta de entrada: quem recebe por HTTP não troca arquivo enquanto a esteira lista ou retira um conjunto
	regMu     sync.RWMutex // protege registros: as páginas dos casos são refeitas fora da esteira
	registros []Registro
	casosMu   sync.Mutex // protege eventos e o arquivo casos.jsonl
	eventos   []EventoCaso
	pagMu     sync.Mutex      // um por vez escrevendo o índice e as páginas dos casos
	sujos     map[string]bool // casos que receberam pacote nesta rodada
	vistos    map[string]bool // sha256 dos pacotes já tratados
	acorda    chan struct{}
	pendentes []Registro // avisos de quarentena a enviar depois de soltar a entrada
}

// despacharAvisos envia os avisos de quarentena acumulados. Fica fora da
// trava da entrada: um webhook lento não pode segurar quem está enviando.
func (c *Central) despacharAvisos() {
	ps := c.pendentes
	c.pendentes = nil
	for _, r := range ps {
		c.avisar(r, nil)
	}
}

// Nova prepara as pastas e lê o estado de uma execução anterior.
func Nova(cfg Config) (*Central, error) {
	if cfg.Pasta == "" {
		return nil, errors.New("informe a pasta da central")
	}
	abs, err := filepath.Abs(cfg.Pasta)
	if err != nil {
		return nil, err
	}
	cfg.Pasta = abs
	if cfg.Intervalo <= 0 {
		cfg.Intervalo = 15 * time.Second
	}
	if cfg.Log == nil {
		cfg.Log = func(string, ...any) {}
	}
	if cfg.Agora == nil {
		cfg.Agora = time.Now
	}
	c := &Central{cfg: cfg, vistos: map[string]bool{}, acorda: make(chan struct{}, 1), sujos: map[string]bool{}}
	for _, d := range []string{c.Entrada(), c.dir("pacotes"), c.Saida(), c.dir("quarentena"), c.dir("bases")} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return nil, err
		}
	}
	if err := c.lerEstado(); err != nil {
		return nil, fmt.Errorf("lendo %s: %w", c.arqEstado(), err)
	}
	if err := c.lerCasos(); err != nil {
		return nil, fmt.Errorf("lendo %s: %w", c.arqCasos(), err)
	}
	return c, nil
}

func (c *Central) dir(n string) string { return filepath.Join(c.cfg.Pasta, n) }

// Entrada é a pasta onde os pacotes chegam; Saida, a dos relatórios.
func (c *Central) Entrada() string   { return c.dir("entrada") }
func (c *Central) Saida() string     { return c.dir("saida") }
func (c *Central) arqEstado() string { return filepath.Join(c.cfg.Pasta, "estado.jsonl") }

func (c *Central) lerEstado() error {
	f, err := os.Open(c.arqEstado())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		var r Registro
		// Linha truncada por queda de energia não impede a central de subir.
		if json.Unmarshal(sc.Bytes(), &r) != nil || r.SHA256 == "" {
			continue
		}
		c.registros = append(c.registros, r)
		if r.Resultado == ResAnalisado || r.Resultado == ResAmostras {
			c.vistos[r.SHA256] = true
		}
	}
	return sc.Err()
}

func (c *Central) registrar(r Registro) {
	r.Quando = c.cfg.Agora().UTC()
	c.regMu.Lock()
	c.registros = append(c.registros, r)
	c.regMu.Unlock()
	if r.Resultado == ResAnalisado && r.Caso != "" {
		c.sujos[r.Caso] = true
	}
	if r.Resultado == ResAnalisado || r.Resultado == ResAmostras {
		c.vistos[r.SHA256] = true
	}
	b, _ := json.Marshal(r)
	f, err := os.OpenFile(c.arqEstado(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		c.cfg.Log("estado não gravado: %v", err)
		return
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Sync()
	_ = f.Close()
}

// Registros devolve uma cópia do histórico, do mais antigo ao mais novo.
func (c *Central) Registros() []Registro { return c.registrosCopia() }

// Acordar pede uma varredura logo, sem esperar o intervalo.
func (c *Central) Acordar() {
	select {
	case c.acorda <- struct{}{}:
	default:
	}
}

// Rodar varre a entrada até o contexto ser cancelado.
func (c *Central) Rodar(ctx context.Context) {
	t := time.NewTicker(c.cfg.Intervalo)
	defer t.Stop()
	// central que já tinha pacotes de uma versão sem casos ganha as páginas ao subir
	if err := c.gravarPaginas(); err != nil {
		c.cfg.Log("índice ou página de caso não gravados: %v", err)
	}
	for {
		c.Varrer(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-c.acorda:
		}
	}
}

// extensões de pacote
const (
	extZip   = ".zip"
	extCifra = ".zip" + cifra.Extensao
)

// ehPacote diz se o nome é de um pacote (e não de um arquivo que o acompanha).
func ehPacote(nome string) bool {
	return strings.HasSuffix(nome, extZip) || strings.HasSuffix(nome, extCifra)
}

// acompanhantes lista os arquivos que vêm com o pacote: hash, assinatura e
// carimbo do tempo (os dois últimos são do .zip, mesmo quando ele vem cifrado).
func acompanhantes(pacote string) []string {
	base := strings.TrimSuffix(pacote, cifra.Extensao)
	out := []string{pacote + ".sha256"}
	if base != pacote {
		out = append(out, base+".sha256")
	}
	return append(out, base+".sig", base+".tsr", base+".p7s")
}

// Varrer trata os pacotes prontos da pasta de entrada. Devolve quantos tratou.
func (c *Central) Varrer(ctx context.Context) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entradaMu.Lock()
	itens, err := os.ReadDir(c.Entrada())
	if err != nil {
		c.entradaMu.Unlock()
		c.cfg.Log("lendo a entrada: %v", err)
		return 0
	}
	var prontos []string
	agora := c.cfg.Agora()
	for _, it := range itens {
		nome := it.Name()
		if it.IsDir() || strings.HasPrefix(nome, ".") || !ehPacote(nome) || !it.Type().IsRegular() {
			continue
		}
		pacote := filepath.Join(c.Entrada(), nome)
		// Pronto quando o hash chegou e nada do conjunto mudou há um tempo: os
		// arquivos chegam um a um, e o pacote grande demora a terminar de copiar.
		ultimo, temHash := time.Time{}, false
		for _, p := range append([]string{pacote}, acompanhantes(pacote)...) {
			info, err := os.Lstat(p)
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			if p == pacote+".sha256" {
				temHash = true
			}
			if info.ModTime().After(ultimo) {
				ultimo = info.ModTime()
			}
		}
		parado := agora.Sub(ultimo)
		switch {
		case temHash && parado >= c.cfg.Espera:
			prontos = append(prontos, pacote)
		case !temHash && parado > 30*time.Minute:
			c.quarentena(pacote, Registro{Arquivo: nome}, "o arquivo de hash (.sha256) não chegou em 30 minutos")
		}
	}
	c.entradaMu.Unlock()
	c.despacharAvisos()
	sort.Strings(prontos)
	n := 0
	for _, p := range prontos {
		if ctx.Err() != nil {
			break
		}
		c.tratar(p)
		n++
	}
	if n > 0 {
		c.posTratamento()
	}
	return n
}

// tratar leva um pacote pela esteira. Qualquer falha de conferência manda o
// conjunto para a quarentena; um pacote com problema não para a fila.
func (c *Central) tratar(pacote string) {
	nome := filepath.Base(pacote)
	reg := Registro{Arquivo: nome}
	c.cfg.Log("%s: chegou", nome)

	// 1. o que chegou é o que foi enviado? (com a entrada travada até o
	// conjunto sair dela)
	defer c.despacharAvisos()
	c.entradaMu.Lock()
	travada := true
	destravar := func() {
		if travada {
			travada = false
			c.entradaMu.Unlock()
		}
	}
	defer destravar()
	soma, _, err := evidence.HashFile(pacote)
	if err != nil {
		c.registrar(Registro{Arquivo: nome, SHA256: "?", Resultado: ResErro, Motivo: err.Error()})
		return
	}
	reg.SHA256 = soma
	esperado, err := lerHash(pacote + ".sha256")
	if err != nil {
		c.quarentena(pacote, reg, "arquivo de hash ilegível: "+err.Error())
		return
	}
	if esperado != soma {
		c.quarentena(pacote, reg, "o pacote não confere com o .sha256: foi alterado ou a transferência falhou")
		return
	}
	if c.vistos[soma] {
		c.descartar(pacote)
		reg.Resultado, reg.Motivo = ResRepetido, "pacote já tratado antes"
		c.registrar(reg)
		c.cfg.Log("%s: repetido, descartado", nome)
		return
	}

	// 2. guarda o conjunto
	guardado, err := c.guardar(pacote)
	destravar()
	if err != nil {
		reg.Resultado, reg.Motivo = ResErro, "não foi possível guardar o pacote: "+err.Error()
		c.registrar(reg)
		return
	}
	// Amostras são arquivos possivelmente maliciosos: ficam cifradas.
	if strings.HasSuffix(nome, "_amostras"+extCifra) {
		reg.Resultado, reg.Motivo = ResAmostras, "pacote de amostras guardado sem decifrar"
		c.registrar(reg)
		c.cfg.Log("%s: amostras guardadas, sem decifrar", nome)
		return
	}
	falha := func(motivo string) {
		c.quarentena(guardado, reg, motivo)
	}

	// 3. decifra
	zipPath := guardado
	if strings.HasSuffix(nome, extCifra) {
		if !cifra.Cifrado(guardado) {
			falha("o arquivo tem extensão .age mas não é um pacote cifrado")
			return
		}
		if len(c.cfg.Identidades) == 0 {
			falha("pacote cifrado, e a central não tem a chave privada de cifragem (-chave-cifragem)")
			return
		}
		zipPath = strings.TrimSuffix(guardado, cifra.Extensao)
		_ = os.Remove(zipPath) // sobra de uma execução interrompida
		somaZip, err := cifra.Decifrar(guardado, zipPath, c.cfg.Identidades)
		if err != nil {
			falha("não foi possível decifrar: " + err.Error())
			return
		}
		if h, err := lerHash(zipPath + ".sha256"); err == nil && h != somaZip {
			_ = os.Remove(zipPath)
			falha("o pacote decifrado não confere com o hash registrado na coleta")
			return
		}
	}

	// 4. confere o selo
	vr, err := evidence.Verify(zipPath)
	if err != nil {
		falha("pacote inválido: " + err.Error())
		return
	}
	if !vr.OK() {
		falha(fmt.Sprintf("%d arquivo(s) do pacote não conferem com o manifesto (primeiro: %s, %s)", len(vr.Problems), vr.Problems[0].File, vr.Problems[0].Reason))
		return
	}
	if m := vr.Manifest; m != nil {
		reg.Host, reg.Caso, reg.SO, reg.Coletado = m.Hostname, m.CaseID, m.OS, m.Started
	}
	if _, err := os.Stat(zipPath + ".sig"); err == nil {
		av, err := assinatura.Verificar(zipPath, c.cfg.ChavePublica)
		switch {
		case err != nil:
			falha("assinatura ilegível: " + err.Error())
			return
		case c.cfg.ChavePublica != nil && !av.ChaveConfiavel:
			falha("o pacote foi assinado por uma chave que não é a da equipe")
			return
		case !av.HashConfere || !av.AssinaturaOK:
			falha("a assinatura do pacote não confere")
			return
		case c.cfg.ChavePublica != nil:
			reg.Assinado = "confere com a chave da equipe"
		default:
			reg.Assinado = "confere com a chave que veio no pacote (informe -chave-publica para exigir a da equipe)"
		}
	} else if c.cfg.ChavePublica != nil {
		falha("pacote sem assinatura, e a central exige a da equipe (-chave-publica)")
		return
	}

	// 5. analisa
	op := c.cfg.Analise
	op.Base = ""
	if base := c.baseDe(reg.Host); base != "" && base != zipPath {
		op.Base, reg.Base = base, filepath.Base(base)
	}
	res, err := analysis.Analisar(zipPath, op, c.cfg.Versao)
	if err != nil {
		reg.Resultado, reg.Motivo = ResErro, "análise não concluída: "+err.Error()
		c.registrar(reg)
		c.cfg.Log("%s: %s", nome, reg.Motivo)
		c.avisar(reg, nil)
		return
	}
	pastaRel := strings.TrimSuffix(filepath.Base(zipPath), extZip) + "_analise"
	pastaAnalise := filepath.Join(c.Saida(), pastaRel)
	_ = os.RemoveAll(pastaAnalise)
	if _, err := res.Gravar(pastaAnalise, zipPath); err != nil {
		reg.Resultado, reg.Motivo = ResErro, "relatório não gravado: "+err.Error()
		c.registrar(reg)
		return
	}
	reg.Resultado = ResAnalisado
	reg.Veredito, reg.Nivel, reg.Risco, reg.Achados = res.Veredito, res.Nivel.String(), res.Risco.Pontuacao, len(res.Achados)
	reg.Relatorio = pastaRel + "/relatorio.html"
	c.registrar(reg)
	c.cfg.Log("%s: analisado (%s, risco %d): %s", nome, reg.Host, reg.Risco, reg.Veredito)
	c.avisar(reg, res)
}

// lerHash lê o primeiro campo de um arquivo .sha256.
func lerHash(arq string) (string, error) {
	info, err := os.Lstat(arq)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 {
		return "", errors.New("não é um arquivo de hash")
	}
	b, err := os.ReadFile(arq)
	if err != nil {
		return "", err
	}
	campos := strings.Fields(string(b))
	if len(campos) == 0 || len(campos[0]) != 64 {
		return "", errors.New("não começa com um SHA-256")
	}
	return strings.ToLower(campos[0]), nil
}

// guardar move o pacote e os acompanhantes da entrada para pacotes/.
func (c *Central) guardar(pacote string) (string, error) {
	destino := filepath.Join(c.dir("pacotes"), filepath.Base(pacote))
	if _, err := os.Lstat(destino); err == nil {
		// Mesmo nome, conteúdo diferente (o igual já foi barrado como repetido).
		destino = filepath.Join(c.dir("pacotes"), c.cfg.Agora().UTC().Format("20060102T150405Z")+"_"+filepath.Base(pacote))
	}
	if err := os.Rename(pacote, destino); err != nil {
		return "", err
	}
	origem := acompanhantes(pacote)
	for i, d := range acompanhantes(destino) {
		if _, err := os.Lstat(origem[i]); err == nil {
			_ = os.Rename(origem[i], d)
		}
	}
	return destino, nil
}

func (c *Central) descartar(pacote string) {
	for _, p := range append([]string{pacote}, acompanhantes(pacote)...) {
		_ = os.Remove(p)
	}
}

// quarentena tira o conjunto de circulação, com o motivo ao lado.
func (c *Central) quarentena(pacote string, reg Registro, motivo string) {
	nome := filepath.Base(pacote)
	dir := filepath.Join(c.dir("quarentena"), c.cfg.Agora().UTC().Format("20060102T150405.000Z")+"_"+strings.TrimSuffix(strings.TrimSuffix(nome, cifra.Extensao), extZip))
	if err := os.MkdirAll(dir, 0o750); err == nil {
		for _, p := range append([]string{pacote, strings.TrimSuffix(pacote, cifra.Extensao)}, acompanhantes(pacote)...) {
			if info, err := os.Lstat(p); err == nil && !info.IsDir() {
				_ = os.Rename(p, filepath.Join(dir, filepath.Base(p)))
			}
		}
		_ = os.WriteFile(filepath.Join(dir, "MOTIVO.txt"), []byte(motivo+"\n"), 0o640)
	}
	reg.Arquivo, reg.Resultado, reg.Motivo = nome, ResQuarentena, motivo
	if reg.SHA256 == "" {
		reg.SHA256 = "?"
	}
	c.registrar(reg)
	c.cfg.Log("%s: QUARENTENA: %s", nome, motivo)
	c.pendentes = append(c.pendentes, reg)
}

// baseDe procura a linha de base da máquina: bases/<host>.zip.
func (c *Central) baseDe(host string) string {
	if host == "" || strings.ContainsAny(host, `/\`) || strings.HasPrefix(host, ".") {
		return ""
	}
	itens, _ := os.ReadDir(c.dir("bases"))
	for _, it := range itens {
		if !it.IsDir() && strings.EqualFold(it.Name(), host+extZip) {
			return filepath.Join(c.dir("bases"), it.Name())
		}
	}
	return ""
}

// posTratamento refaz o consolidado e o índice depois de uma rodada.
func (c *Central) posTratamento() {
	if !c.cfg.SemConsolidar {
		c.consolidar()
	}
	if !c.cfg.SemConsolidar {
		for caso := range c.sujos {
			c.consolidarCaso(caso)
		}
	}
	c.sujos = map[string]bool{}
	if err := c.gravarPaginas(); err != nil {
		c.cfg.Log("índice ou página de caso não gravados: %v", err)
	}
}

// maxConsolidado limita quantas máquinas entram no consolidado, que reanalisa
// cada pacote: as mais recentes primeiro.
const maxConsolidado = 200

// pacotesAtuais devolve o pacote mais recente de cada máquina.
func (c *Central) pacotesAtuais() []string {
	porHost := map[string]string{}
	var ordem []string
	for i := len(c.registros) - 1; i >= 0; i-- {
		r := c.registros[i]
		if r.Resultado != ResAnalisado || r.Host == "" {
			continue
		}
		k := strings.ToLower(r.Host)
		if _, ok := porHost[k]; ok {
			continue
		}
		p := filepath.Join(c.dir("pacotes"), strings.TrimSuffix(r.Arquivo, cifra.Extensao))
		if _, err := os.Stat(p); err != nil {
			continue
		}
		porHost[k] = p
		if ordem = append(ordem, p); len(ordem) == maxConsolidado {
			break
		}
	}
	sort.Strings(ordem)
	return ordem
}

func (c *Central) consolidar() {
	pacotes := c.pacotesAtuais()
	if len(pacotes) < 2 {
		return
	}
	dir := filepath.Join(c.Saida(), "consolidado")
	cons, err := analysis.Consolidar(pacotes, c.cfg.Analise, c.cfg.Versao, dir, nil)
	if err != nil {
		c.cfg.Log("consolidado não gerado: %v", err)
		return
	}
	if _, err := cons.Gravar(dir); err != nil {
		c.cfg.Log("consolidado não gravado: %v", err)
		return
	}
	c.cfg.Log("consolidado refeito com %d máquina(s)", len(pacotes))
}
