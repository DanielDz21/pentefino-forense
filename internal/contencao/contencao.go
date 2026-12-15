// Package contencao aplica, na máquina investigada, medidas de contenção que
// podem ser desfeitas: isolar a rede mantendo o endereço da equipe, bloquear
// uma conta e suspender um processo. Só roda depois que a coleta daquela
// máquina está selada, e registra cada medida, com o modo de desfazer, num
// arquivo ao lado do pacote.
package contencao

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/assinatura"
	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

// Ações registradas.
const (
	AcaoIsolar    = "isolar_rede"
	AcaoConta     = "bloquear_conta"
	AcaoProcesso  = "suspender_processo"
	AcaoDesfazer  = "desfazer"
	resultadoOK   = "ok"
	formatoRegist = "pentefino-forense/contencao/v1"
)

// Registro é uma linha do arquivo de contenção. O arquivo só cresce: desfazer
// uma medida acrescenta uma linha, não apaga a anterior.
type Registro struct {
	Formato   string            `json:"formato"`
	ID        int               `json:"id"`
	Quando    time.Time         `json:"quando_utc"`
	Acao      string            `json:"acao"`
	Alvo      string            `json:"alvo"`
	Desfaz    int               `json:"desfaz_id,omitempty"` // em "desfazer": a medida desfeita
	Maquina   string            `json:"maquina"`
	Sistema   string            `json:"sistema"`
	Operador  string            `json:"operador,omitempty"`
	Pacote    string            `json:"pacote"`
	PacoteSHA string            `json:"pacote_sha256"`
	Antes     map[string]string `json:"estado_anterior,omitempty"`
	Comandos  []string          `json:"comandos"`
	Desfazer  []string          `json:"como_desfazer,omitempty"`
	Resultado string            `json:"resultado"`
	Anterior  string            `json:"sha256_linha_anterior"` // encadeia as linhas
}

// OK diz se a medida foi aplicada.
func (r Registro) OK() bool { return r.Resultado == resultadoOK }

// Pedido é o que o operador quer aplicar.
type Pedido struct {
	Isolar    bool
	Manter    []netip.Addr // endereços que continuam alcançáveis (a equipe)
	SemAcesso bool         // isolar sem manter endereço nenhum (só console)
	Contas    []string
	Processos []int
}

// Vazio diz se o pedido não tem medida nenhuma.
func (p Pedido) Vazio() bool { return !p.Isolar && len(p.Contas) == 0 && len(p.Processos) == 0 }

// Sessao é uma contenção sobre um pacote selado desta máquina.
type Sessao struct {
	Pacote    string
	PacoteSHA string
	Maquina   string
	Sistema   string // "linux" ou "windows"
	Operador  string
	Arquivo   string // registro, ao lado do pacote
	Chave     ed25519.PrivateKey
	sis       sistema
	agora     func() time.Time
}

// ArquivoDoRegistro devolve o caminho do registro de contenção de um pacote.
func ArquivoDoRegistro(pacote string) string {
	return strings.TrimSuffix(strings.TrimRight(pacote, `/\`), ".zip") + "_contencao.jsonl"
}

// Abrir confere o pacote e devolve a sessão. Recusa pacote que não está
// íntegro, que é de outra máquina ou que foi coletado de um disco montado:
// contenção só depois de a evidência desta máquina estar preservada.
func Abrir(pacote, so string) (*Sessao, error) {
	v, err := evidence.Verify(pacote)
	if err != nil {
		return nil, fmt.Errorf("não consegui abrir o pacote: %w", err)
	}
	if !v.OK() {
		return nil, fmt.Errorf("o pacote não está íntegro (%d divergência(s)): refaça a coleta antes de conter", len(v.Problems))
	}
	m := v.Manifest
	if m == nil || m.Finished.IsZero() {
		return nil, errors.New("o pacote não tem manifesto de coleta concluída")
	}
	if m.DiscoMontado != "" {
		return nil, errors.New("o pacote é de um disco montado, não desta máquina em execução")
	}
	host, _ := os.Hostname()
	if !strings.EqualFold(m.Hostname, host) {
		return nil, fmt.Errorf("o pacote é da máquina %q e esta é %q: a contenção só roda na máquina que foi coletada", m.Hostname, host)
	}
	sha := ""
	if info, err := os.Stat(pacote); err == nil && !info.IsDir() {
		if sha, _, err = evidence.HashFile(pacote); err != nil {
			return nil, err
		}
	} else if b, err := os.ReadFile(strings.TrimRight(pacote, `/\`) + "/" + evidence.ManifestFile); err == nil {
		s := sha256.Sum256(b)
		sha = "manifesto:" + hex.EncodeToString(s[:])
	}
	return &Sessao{Pacote: pacote, PacoteSHA: sha, Maquina: host, Sistema: so, Arquivo: ArquivoDoRegistro(pacote), sis: sistemaReal{}, agora: time.Now}, nil
}

// Ler devolve os registros de um arquivo de contenção e confere o
// encadeamento das linhas.
func Ler(arquivo string) ([]Registro, error) {
	dados, err := os.ReadFile(arquivo)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rs []Registro
	anterior := ""
	sc := bufio.NewScanner(bytes.NewReader(dados))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for n := 1; sc.Scan(); n++ {
		linha := bytes.TrimSpace(sc.Bytes())
		if len(linha) == 0 {
			continue
		}
		var r Registro
		if err := json.Unmarshal(linha, &r); err != nil {
			return nil, fmt.Errorf("%s, linha %d: %w", arquivo, n, err)
		}
		if r.Anterior != anterior {
			return nil, fmt.Errorf("%s, linha %d: o encadeamento não confere (linha alterada, apagada ou fora de ordem)", arquivo, n)
		}
		s := sha256.Sum256(linha)
		anterior = hex.EncodeToString(s[:])
		rs = append(rs, r)
	}
	return rs, sc.Err()
}

// Ativas devolve as medidas aplicadas e ainda não desfeitas, na ordem em que
// foram aplicadas.
func Ativas(rs []Registro) []Registro {
	desfeita := map[int]bool{}
	for _, r := range rs {
		if r.Acao == AcaoDesfazer && r.OK() {
			desfeita[r.Desfaz] = true
		}
	}
	var at []Registro
	for _, r := range rs {
		if r.Acao != AcaoDesfazer && r.OK() && !desfeita[r.ID] {
			at = append(at, r)
		}
	}
	return at
}

// gravar acrescenta o registro ao arquivo, encadeado à linha anterior, e
// refaz a assinatura do arquivo quando há chave.
func (s *Sessao) gravar(r *Registro) error {
	anteriores, err := Ler(s.Arquivo)
	if err != nil {
		return err
	}
	r.Formato, r.ID, r.Quando = formatoRegist, len(anteriores)+1, s.agora().UTC().Truncate(time.Second)
	r.Maquina, r.Sistema, r.Operador, r.Pacote, r.PacoteSHA = s.Maquina, s.Sistema, s.Operador, baseDe(s.Pacote), s.PacoteSHA
	if dados, err := os.ReadFile(s.Arquivo); err == nil {
		linhas := bytes.Split(bytes.TrimSpace(dados), []byte("\n"))
		h := sha256.Sum256(bytes.TrimSpace(linhas[len(linhas)-1]))
		r.Anterior = hex.EncodeToString(h[:])
	}
	linha, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(s.Arquivo, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(append(linha, '\n')); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if s.Chave != nil {
		a, err := assinatura.Assinar(s.Arquivo, s.Chave, s.Operador, "")
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(a, "", "  ")
		return os.WriteFile(s.Arquivo+".sig", append(b, '\n'), 0o644)
	}
	return nil
}

func baseDe(p string) string {
	p = strings.TrimRight(p, `/\`)
	return p[strings.LastIndexAny(p, `/\`)+1:]
}

// medida é uma ação pronta para aplicar: o que roda, o estado de antes e
// como desfazer.
type medida struct {
	acao, alvo string
	antes      map[string]string
	comandos   []string // descrição do que roda, para o registro e para a confirmação
	desfazer   []string
	aplicar    func() error
}

var (
	reConta = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._ $-]{0,63}$`)
)

// Planejar confere o pedido e devolve as medidas, sem aplicar nada. É o que
// o comando mostra antes de pedir a confirmação.
func (s *Sessao) Planejar(p Pedido) ([]medida, []string, error) {
	p2 := s.plataforma()
	var ms []medida
	var avisos []string
	if p.Isolar {
		manter := append([]netip.Addr{}, p.Manter...)
		if !p.SemAcesso {
			// Não cortar o próprio acesso: quem chegou por SSH continua chegando.
			if campos := strings.Fields(s.sis.env("SSH_CONNECTION")); len(campos) > 0 {
				if ip, err := netip.ParseAddr(campos[0]); err == nil && !contem(manter, ip.Unmap()) {
					manter = append(manter, ip.Unmap())
					avisos = append(avisos, fmt.Sprintf("você está conectado por SSH a partir de %s: o endereço foi mantido para não cortar o seu acesso", ip.Unmap()))
				}
			}
			if len(manter) == 0 {
				return nil, nil, errors.New("isolar sem endereço mantido corta todo acesso pela rede: informe -manter com o endereço da equipe, ou -sem-acesso se a máquina vai ser operada só pelo console")
			}
		} else if len(manter) > 0 {
			return nil, nil, errors.New("-sem-acesso não combina com -manter")
		}
		sort.Slice(manter, func(i, j int) bool { return manter[i].Less(manter[j]) })
		m, err := p2.isolar(manter)
		if err != nil {
			return nil, nil, err
		}
		ms = append(ms, m)
	}
	eu := map[string]bool{}
	for _, v := range []string{"USER", "LOGNAME", "SUDO_USER", "USERNAME"} {
		if u := s.sis.env(v); u != "" {
			eu[strings.ToLower(u)] = true
		}
	}
	for _, c := range p.Contas {
		if !reConta.MatchString(c) {
			return nil, nil, fmt.Errorf("nome de conta inválido: %q", c)
		}
		if eu[strings.ToLower(c)] {
			return nil, nil, fmt.Errorf("a conta %q é a que está rodando este comando: bloqueá-la cortaria o seu acesso", c)
		}
		m, err := p2.bloquearConta(c)
		if err != nil {
			return nil, nil, err
		}
		ms = append(ms, m)
	}
	meus := s.sis.ancestrais()
	for _, pid := range p.Processos {
		if pid <= 4 {
			return nil, nil, fmt.Errorf("o processo %d é do sistema e não pode ser suspenso", pid)
		}
		if meus[pid] {
			return nil, nil, fmt.Errorf("o processo %d é este comando ou um dos que o iniciaram (terminal, sessão): suspendê-lo cortaria o seu acesso", pid)
		}
		inicio, nome, err := s.sis.processo(pid)
		if err != nil {
			return nil, nil, fmt.Errorf("processo %d: %w", pid, err)
		}
		pid := pid
		ms = append(ms, medida{acao: AcaoProcesso, alvo: fmt.Sprintf("%d (%s)", pid, nome),
			antes:    map[string]string{"pid": strconv.Itoa(pid), "nome": nome, "inicio": inicio},
			comandos: []string{fmt.Sprintf("suspender o processo %d (%s)", pid, nome)},
			desfazer: []string{fmt.Sprintf("retomar o processo %d, se ainda for o mesmo (pentefino conter -desfazer)", pid)},
			aplicar:  func() error { return s.sis.suspender(pid) }})
	}
	return ms, avisos, nil
}

func contem(l []netip.Addr, a netip.Addr) bool {
	for _, x := range l {
		if x == a {
			return true
		}
	}
	return false
}

// Aplicar executa as medidas, uma a uma, gravando cada uma no registro. Para
// na primeira que falhar (ela também fica registrada, como falha).
func (s *Sessao) Aplicar(ms []medida) ([]Registro, error) {
	var feitos []Registro
	for _, m := range ms {
		r := Registro{Acao: m.acao, Alvo: m.alvo, Antes: m.antes, Comandos: m.comandos, Desfazer: m.desfazer, Resultado: resultadoOK}
		erro := m.aplicar()
		if erro != nil {
			r.Resultado = "falhou: " + erro.Error()
		}
		if err := s.gravar(&r); err != nil {
			return feitos, fmt.Errorf("a medida %q foi aplicada mas o registro não pôde ser gravado: %w", m.acao, err)
		}
		feitos = append(feitos, r)
		if erro != nil {
			return feitos, fmt.Errorf("%s (%s): %w", m.acao, m.alvo, erro)
		}
	}
	return feitos, nil
}

// Desfazer desfaz as medidas ativas, da mais recente para a mais antiga. Com
// so diferente de zero, desfaz só a medida com esse id.
func (s *Sessao) Desfazer(so int) ([]Registro, error) {
	rs, err := Ler(s.Arquivo)
	if err != nil {
		return nil, err
	}
	ativas := Ativas(rs)
	if len(ativas) == 0 {
		return nil, errors.New("não há medida de contenção ativa neste registro")
	}
	p := s.plataforma()
	var feitos []Registro
	var primeiro error
	achou := false
	for i := len(ativas) - 1; i >= 0; i-- {
		a := ativas[i]
		if so != 0 && a.ID != so {
			continue
		}
		achou = true
		r := Registro{Acao: AcaoDesfazer, Alvo: a.Acao + ": " + a.Alvo, Desfaz: a.ID, Resultado: resultadoOK}
		var erro error
		switch a.Acao {
		case AcaoIsolar:
			r.Comandos, erro = p.liberar(a.Antes)
		case AcaoConta:
			r.Comandos, erro = p.desbloquearConta(a.Antes)
		case AcaoProcesso:
			pid, _ := strconv.Atoi(a.Antes["pid"])
			r.Comandos = []string{fmt.Sprintf("retomar o processo %d", pid)}
			inicio, _, e := s.sis.processo(pid)
			switch {
			case e != nil:
				r.Comandos = []string{fmt.Sprintf("o processo %d não existe mais: nada a retomar", pid)}
			case inicio != a.Antes["inicio"]:
				r.Comandos = []string{fmt.Sprintf("o número %d agora é de outro processo: nada foi retomado", pid)}
			default:
				erro = s.sis.retomar(pid)
			}
		default:
			erro = fmt.Errorf("ação desconhecida no registro: %s", a.Acao)
		}
		if erro != nil {
			r.Resultado = "falhou: " + erro.Error()
			if primeiro == nil {
				primeiro = fmt.Errorf("desfazer %s (%s): %w", a.Acao, a.Alvo, erro)
			}
		}
		if err := s.gravar(&r); err != nil {
			return feitos, err
		}
		feitos = append(feitos, r)
	}
	if !achou {
		return nil, fmt.Errorf("não há medida ativa com o id %d", so)
	}
	return feitos, primeiro
}

// Descrever devolve o texto de uma medida para a confirmação.
func Descrever(ms []medida) []string {
	var l []string
	for _, m := range ms {
		l = append(l, fmt.Sprintf("%s: %s", m.acao, m.alvo))
		for _, c := range m.comandos {
			l = append(l, "    faz:      "+c)
		}
		for _, d := range m.desfazer {
			l = append(l, "    desfazer: "+d)
		}
	}
	return l
}

// sistema é o que a contenção precisa da máquina. Os testes trocam por um
// de mentira.
type sistema interface {
	rodar(entrada, nome string, args ...string) (string, error)
	ler(arquivo string) ([]byte, error)
	env(nome string) string
	processo(pid int) (inicio, nome string, err error)
	ancestrais() map[int]bool
	suspender(pid int) error
	retomar(pid int) error
}

// plataforma monta as medidas de rede e de conta para um sistema.
type plataforma interface {
	isolar(manter []netip.Addr) (medida, error)
	liberar(antes map[string]string) ([]string, error)
	bloquearConta(nome string) (medida, error)
	desbloquearConta(antes map[string]string) ([]string, error)
}

func (s *Sessao) plataforma() plataforma {
	if s.Sistema == "windows" {
		return &platWindows{s.sis}
	}
	return &platLinux{s.sis}
}

func lista(as []netip.Addr) string {
	t := make([]string, len(as))
	for i, a := range as {
		t[i] = a.String()
	}
	if len(t) == 0 {
		return "nenhum endereço"
	}
	return strings.Join(t, ", ")
}
