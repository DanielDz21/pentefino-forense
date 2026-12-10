package registro

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ControlSet devolve o nome do conjunto de controle em uso (ex.: ControlSet001).
func ControlSet(sys *Hive) string {
	if k, err := sys.Chave(`Select`); err == nil {
		if v, err := k.Valor("Current"); err == nil && v.Uint() > 0 && v.Uint() < 1000 {
			return fmt.Sprintf("ControlSet%03d", v.Uint())
		}
	}
	return "ControlSet001"
}

// ---- Shimcache (AppCompatCache) ----

// EntradaShimcache é um item do cache de compatibilidade de aplicativos.
type EntradaShimcache struct {
	Posicao    int       `json:"posicao"`
	Caminho    string    `json:"caminho"`
	Modificado time.Time `json:"modificado_utc"`
	Executado  string    `json:"executado"` // sim, não ou "" quando o formato não informa
}

// Shimcache interpreta o valor AppCompatCache do hive SYSTEM.
func Shimcache(sys *Hive) ([]EntradaShimcache, error) {
	k, err := sys.Chave(ControlSet(sys) + `\Control\Session Manager\AppCompatCache`)
	if err != nil {
		return nil, err
	}
	v, err := k.Valor("AppCompatCache")
	if err != nil {
		return nil, err
	}
	return InterpretarShimcache(v.Dados)
}

// InterpretarShimcache decodifica o conteúdo bruto do valor AppCompatCache
// (Windows 7, 8, 8.1, 10 e 11).
func InterpretarShimcache(b []byte) (out []EntradaShimcache, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("AppCompatCache corrompido após %d entradas: %v", len(out), r)
		}
	}()
	le := binary.LittleEndian
	if len(b) < 128 {
		return nil, errors.New("AppCompatCache curto demais")
	}
	cab := le.Uint32(b)
	switch {
	case (cab == 0x30 || cab == 0x34) && string(b[cab:cab+4]) == "10ts": // Windows 10/11
		for p, i := int(cab), 0; p+12 <= len(b) && string(b[p:p+4]) == "10ts"; i++ {
			prox := p + 12 + int(le.Uint32(b[p+8:]))
			q := p + 12
			n := int(le.Uint16(b[q:]))
			e := EntradaShimcache{Posicao: i, Caminho: utf16s(b[q+2 : q+2+n])}
			q += 2 + n
			e.Modificado = filetime(le.Uint64(b[q:]))
			dt := int(le.Uint32(b[q+8:]))
			e.Executado = "não"
			if temTag(b[q+12:q+12+dt], 0x100) {
				e.Executado = "sim"
			}
			out = append(out, e)
			p = prox
		}
	case string(b[128:132]) == "00ts" || string(b[128:132]) == "10ts": // Windows 8 e 8.1
		for p, i := 128, 0; p+12 <= len(b) && (string(b[p:p+4]) == "00ts" || string(b[p:p+4]) == "10ts"); i++ {
			prox := p + 12 + int(le.Uint32(b[p+8:]))
			q := p + 12
			n := int(le.Uint16(b[q:]))
			e := EntradaShimcache{Posicao: i, Caminho: utf16s(b[q+2 : q+2+n])}
			q += 2 + n
			q += 2 + int(le.Uint16(b[q:])) // dados do pacote (aplicativos da loja)
			ins := le.Uint32(b[q:])
			e.Modificado = filetime(le.Uint64(b[q+8:]))
			e.Executado = map[bool]string{true: "sim", false: "não"}[ins&2 != 0]
			out = append(out, e)
			p = prox
		}
	case cab == 0xBADC0FEE: // Windows 7 e 2008 R2
		n := int(le.Uint32(b[4:]))
		x64 := le.Uint32(b[128+4:]) == 0 // preenchimento só existe na versão 64 bits
		tam := 32
		if x64 {
			tam = 48
		}
		for i := 0; i < n && 128+(i+1)*tam <= len(b); i++ {
			e := b[128+i*tam:]
			pl := int(le.Uint16(e))
			var po int
			var mod uint64
			var ins uint32
			if x64 {
				po, mod, ins = int(le.Uint64(e[8:])), le.Uint64(e[16:]), le.Uint32(e[24:])
			} else {
				po, mod, ins = int(le.Uint32(e[4:])), le.Uint64(e[8:]), le.Uint32(e[16:])
			}
			out = append(out, EntradaShimcache{Posicao: i, Caminho: utf16s(b[po : po+pl]), Modificado: filetime(mod),
				Executado: map[bool]string{true: "sim", false: "não"}[ins&2 != 0]})
		}
	default:
		return nil, fmt.Errorf("formato de AppCompatCache não suportado (cabeçalho 0x%x)", cab)
	}
	for i := range out {
		out[i].Caminho = strings.TrimPrefix(out[i].Caminho, `\??\`)
	}
	return out, nil
}

// temTag procura uma marca (tag) nos dados de uma entrada do Windows 10/11.
func temTag(d []byte, tag uint32) bool {
	le := binary.LittleEndian
	for i := 0; i+8 <= len(d); {
		t, n := le.Uint32(d[i:]), int(le.Uint32(d[i+4:]))
		if n < 0 || i+8+n > len(d) {
			return false
		}
		if t == tag {
			return true
		}
		i += 8 + (n+3)&^3
	}
	return false
}

// ---- Amcache ----

// EntradaAmcache é um arquivo executável registrado no Amcache.hve.
type EntradaAmcache struct {
	Caminho    string    `json:"caminho"`
	Nome       string    `json:"nome"`
	SHA1       string    `json:"sha1"`
	Tamanho    uint64    `json:"tamanho"`
	Editor     string    `json:"editor,omitempty"`
	Versao     string    `json:"versao,omitempty"`
	Produto    string    `json:"produto,omitempty"`
	LinkDate   string    `json:"data_compilacao,omitempty"`
	ProgramaID string    `json:"programa_id,omitempty"`
	SistemaOp  bool      `json:"componente_do_sistema"`
	Registrado time.Time `json:"registrado_utc"` // última escrita da chave: primeira vez que o arquivo foi visto
}

// Amcache lista os arquivos do Amcache.hve (formato novo e antigo).
func Amcache(h *Hive) ([]EntradaAmcache, error) {
	var out []EntradaAmcache
	if k, err := h.Chave(`Root\InventoryApplicationFile`); err == nil {
		subs, err := k.Subchaves()
		for _, s := range subs {
			e := EntradaAmcache{Caminho: s.Texto("LowerCaseLongPath"), Nome: s.Texto("Name"), Editor: s.Texto("Publisher"),
				Versao: s.Texto("Version"), Produto: s.Texto("ProductName"), LinkDate: s.Texto("LinkDate"),
				ProgramaID: s.Texto("ProgramId"), SistemaOp: s.Texto("IsOsComponent") == "1", Registrado: s.Modificada}
			e.SHA1 = sha1Amcache(s.Texto("FileId"))
			if v, err := s.Valor("Size"); err == nil {
				if v.Tipo == RegSZ {
					fmt.Sscan(strings.TrimPrefix(v.Texto(), "0x"), &e.Tamanho)
					if strings.HasPrefix(v.Texto(), "0x") {
						fmt.Sscanf(v.Texto(), "0x%x", &e.Tamanho)
					}
				} else {
					e.Tamanho = v.Uint()
				}
			}
			out = append(out, e)
		}
		return out, err
	}
	k, err := h.Chave(`Root\File`)
	if err != nil {
		return nil, errors.New("Amcache sem InventoryApplicationFile nem File")
	}
	vols, err := k.Subchaves()
	for _, vol := range vols {
		arqs, _ := vol.Subchaves()
		for _, a := range arqs {
			e := EntradaAmcache{Caminho: a.Texto("15"), SHA1: sha1Amcache(a.Texto("101")), Editor: a.Texto("1"),
				Produto: a.Texto("0"), Versao: a.Texto("5"), Registrado: a.Modificada}
			if v, err := a.Valor("6"); err == nil {
				e.Tamanho = v.Uint()
			}
			e.Nome = e.Caminho[strings.LastIndex(e.Caminho, `\`)+1:]
			out = append(out, e)
		}
	}
	return out, err
}

func sha1Amcache(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) == 44 && strings.HasPrefix(s, "0000") {
		return s[4:]
	}
	return s
}

// ---- UserAssist ----

// EntradaUserAssist é um programa aberto pelo usuário via Explorer.
type EntradaUserAssist struct {
	Programa  string    `json:"programa"`
	Execucoes int       `json:"execucoes"`
	Foco      int       `json:"vezes_em_foco"`
	TempoFoco string    `json:"tempo_em_foco,omitempty"`
	Ultima    time.Time `json:"ultima_execucao_utc"`
	Tipo      string    `json:"tipo"` // executável ou atalho
}

var pastasConhecidas = map[string]string{
	"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": `C:\Windows\System32`,
	"{6D809377-6AF0-444B-8957-A3773F02200E}": `C:\Program Files`,
	"{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": `C:\Program Files (x86)`,
	"{F38BF404-1D43-42F2-9305-67DE0B28FC23}": `C:\Windows`,
	"{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": `C:\Windows\SysWOW64`,
	"{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}": `C:\ProgramData\Microsoft\Windows\Start Menu\Programs`,
	"{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}": `%APPDATA%\Microsoft\Windows\Start Menu\Programs`,
	"{9E3995AB-1F9C-4F13-B827-48B24B6C7174}": `%APPDATA%\Microsoft\Internet Explorer\Quick Launch\User Pinned`,
	"{374DE290-123F-4565-9164-39C4925E467B}": `%USERPROFILE%\Downloads`,
	"{FDD39AD0-238F-46AF-ADB4-6C85480369C7}": `%USERPROFILE%\Documents`,
	"{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}": `%USERPROFILE%\Desktop`,
}

// UserAssist interpreta as chaves UserAssist de um NTUSER.DAT.
func UserAssist(ntuser *Hive) ([]EntradaUserAssist, error) {
	k, err := ntuser.Chave(`Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`)
	if err != nil {
		return nil, err
	}
	guids, err := k.Subchaves()
	var out []EntradaUserAssist
	le := binary.LittleEndian
	for _, g := range guids {
		cnt, err := g.Subchave("Count")
		if err != nil {
			continue
		}
		tipo := "outro"
		switch strings.ToUpper(g.Nome) {
		case "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}", "{75048700-EF1F-11D0-9888-006097DEACF9}":
			tipo = "executável"
		case "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}", "{5E6AB780-7743-11CF-A12B-00AA004AE837}":
			tipo = "atalho"
		}
		vals, _ := cnt.Valores()
		for _, v := range vals {
			nome := rot13(v.Nome)
			if strings.HasPrefix(nome, "UEME_CTL") {
				continue
			}
			for guid, p := range pastasConhecidas {
				if strings.HasPrefix(strings.ToUpper(nome), guid) {
					nome = p + nome[len(guid):]
					break
				}
			}
			e := EntradaUserAssist{Programa: nome, Tipo: tipo}
			switch {
			case len(v.Dados) >= 68: // Windows 7 em diante
				e.Execucoes = int(le.Uint32(v.Dados[4:]))
				e.Foco = int(le.Uint32(v.Dados[8:]))
				e.TempoFoco = (time.Duration(le.Uint32(v.Dados[12:])) * time.Millisecond).String()
				e.Ultima = filetime(le.Uint64(v.Dados[60:]))
			case len(v.Dados) == 16: // XP
				if n := int(le.Uint32(v.Dados[4:])); n > 5 {
					e.Execucoes = n - 5
				}
				e.Ultima = filetime(le.Uint64(v.Dados[8:]))
			default:
				continue
			}
			out = append(out, e)
		}
	}
	return out, err
}

func rot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}

// ---- BAM ----

// EntradaBAM é um programa registrado pelo Background Activity Moderator.
type EntradaBAM struct {
	SID     string    `json:"sid"`
	Caminho string    `json:"caminho"`
	Ultima  time.Time `json:"ultima_execucao_utc"`
}

// BAM lista as execuções registradas pelo BAM (Windows 10 1709 em diante).
func BAM(sys *Hive) ([]EntradaBAM, error) {
	cs := ControlSet(sys)
	var k *Chave
	var err error
	for _, p := range []string{`\Services\bam\State\UserSettings`, `\Services\bam\UserSettings`} {
		if k, err = sys.Chave(cs + p); err == nil {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	sids, err := k.Subchaves()
	var out []EntradaBAM
	for _, s := range sids {
		vals, _ := s.Valores()
		for _, v := range vals {
			if len(v.Dados) < 8 || v.Tipo != RegBinary {
				continue
			}
			out = append(out, EntradaBAM{SID: s.Nome, Caminho: v.Nome, Ultima: filetime(binary.LittleEndian.Uint64(v.Dados))})
		}
	}
	return out, err
}

// ---- Serviços ----

// Servico é um serviço ou driver registrado.
type Servico struct {
	Nome       string    `json:"nome"`
	Exibicao   string    `json:"nome_exibicao,omitempty"`
	Caminho    string    `json:"caminho"`
	DLL        string    `json:"service_dll,omitempty"`
	Inicio     string    `json:"inicio"`
	Tipo       string    `json:"tipo"`
	Conta      string    `json:"conta,omitempty"`
	Modificada time.Time `json:"chave_modificada_utc"`
}

var tiposInicio = map[uint64]string{0: "boot", 1: "sistema", 2: "automático", 3: "manual", 4: "desativado"}

// Servicos lista os serviços e drivers do conjunto de controle atual.
func Servicos(sys *Hive) ([]Servico, error) {
	k, err := sys.Chave(ControlSet(sys) + `\Services`)
	if err != nil {
		return nil, err
	}
	subs, err := k.Subchaves()
	var out []Servico
	for _, s := range subs {
		img := s.Texto("ImagePath")
		tv, errT := s.Valor("Type")
		if img == "" && errT != nil {
			continue
		}
		sv := Servico{Nome: s.Nome, Exibicao: s.Texto("DisplayName"), Caminho: img, Conta: s.Texto("ObjectName"), Modificada: s.Modificada}
		if v, err := s.Valor("Start"); err == nil {
			sv.Inicio = tiposInicio[v.Uint()]
		}
		if errT == nil {
			t := tv.Uint()
			switch {
			case t&0x3 != 0:
				sv.Tipo = "driver"
			case t&0x10 != 0:
				sv.Tipo = "processo próprio"
			case t&0x20 != 0:
				sv.Tipo = "processo compartilhado"
			default:
				sv.Tipo = fmt.Sprintf("0x%x", t)
			}
		}
		if p, err := s.Subchave("Parameters"); err == nil {
			sv.DLL = p.Texto("ServiceDll")
		}
		out = append(out, sv)
	}
	return out, err
}

// ---- Autoexecução ----

// Autoexec é um ponto de inicialização automática encontrado no registro.
type Autoexec struct {
	Hive       string    `json:"hive"`
	Chave      string    `json:"chave"`
	Nome       string    `json:"nome"`
	Comando    string    `json:"comando"`
	Modificada time.Time `json:"chave_modificada_utc"`
}

var locaisAutoexec = map[string][]string{
	"SOFTWARE": {
		`Microsoft\Windows\CurrentVersion\Run`, `Microsoft\Windows\CurrentVersion\RunOnce`,
		`Microsoft\Windows\CurrentVersion\RunOnceEx`, `Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`,
		`WOW6432Node\Microsoft\Windows\CurrentVersion\Run`, `WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce`,
		`Microsoft\Windows NT\CurrentVersion\Winlogon|Shell|Userinit|Taskman|AppSetup`,
		`Microsoft\Windows NT\CurrentVersion\Windows|AppInit_DLLs|Load|Run`,
		`WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows|AppInit_DLLs`,
		`Microsoft\Windows NT\CurrentVersion\Image File Execution Options\*|Debugger|GlobalFlag`,
		`Microsoft\Windows NT\CurrentVersion\SilentProcessExit\*|MonitorProcess`,
	},
	"NTUSER": {
		`Software\Microsoft\Windows\CurrentVersion\Run`, `Software\Microsoft\Windows\CurrentVersion\RunOnce`,
		`Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`,
		`Software\Microsoft\Windows NT\CurrentVersion\Windows|Load|Run`,
		`Software\Microsoft\Windows NT\CurrentVersion\Winlogon|Shell`,
		`Environment|UserInitMprLogonScript`,
	},
	"SYSTEM": {
		`{CS}\Control\Session Manager|BootExecute|SetupExecute|Execute`,
		`{CS}\Control\Lsa|Security Packages|Authentication Packages|Notification Packages`,
		`{CS}\Control\NetworkProvider\Order|ProviderOrder`,
	},
}

// Autoexecucoes lista os pontos de autoexecução de um hive. tipo é
// SOFTWARE, SYSTEM ou NTUSER.
func Autoexecucoes(h *Hive, tipo string) []Autoexec {
	var out []Autoexec
	for _, loc := range locaisAutoexec[tipo] {
		caminho, filtro, _ := strings.Cut(loc, "|")
		caminho = strings.ReplaceAll(caminho, "{CS}", ControlSet(h))
		var nomes []string
		if filtro != "" {
			nomes = strings.Split(filtro, "|")
		}
		var chaves []*Chave
		if base, sub, ok := strings.Cut(caminho, `\*`); ok && sub == "" {
			if k, err := h.Chave(base); err == nil {
				chaves, _ = k.Subchaves()
			}
		} else if k, err := h.Chave(caminho); err == nil {
			chaves = []*Chave{k}
		}
		for _, k := range chaves {
			vals, _ := k.Valores()
			for _, v := range vals {
				if nomes != nil && !contem(nomes, v.Nome) {
					continue
				}
				c := strings.TrimSpace(v.Texto())
				if c == "" {
					continue
				}
				ch := caminho
				if strings.HasSuffix(ch, `\*`) {
					ch = strings.TrimSuffix(ch, "*") + k.Nome
				}
				out = append(out, Autoexec{Hive: tipo, Chave: ch, Nome: v.Nome, Comando: c, Modificada: k.Modificada})
			}
		}
	}
	return out
}

func contem(l []string, s string) bool {
	for _, x := range l {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// ---- USB ----

// DispositivoUSB é um dispositivo de armazenamento USB já conectado.
type DispositivoUSB struct {
	Dispositivo string    `json:"dispositivo"`
	Nome        string    `json:"nome"`
	Serial      string    `json:"serial"`
	Primeira    time.Time `json:"primeira_conexao_utc"`
	Ultima      time.Time `json:"ultima_conexao_utc"`
	Remocao     time.Time `json:"ultima_remocao_utc"`
}

// USB lista os dispositivos de armazenamento USB (USBSTOR) do hive SYSTEM.
func USB(sys *Hive) ([]DispositivoUSB, error) {
	k, err := sys.Chave(ControlSet(sys) + `\Enum\USBSTOR`)
	if err != nil {
		return nil, err
	}
	tipos, err := k.Subchaves()
	var out []DispositivoUSB
	for _, t := range tipos {
		series, _ := t.Subchaves()
		for _, s := range series {
			d := DispositivoUSB{Dispositivo: t.Nome, Nome: s.Texto("FriendlyName"), Serial: strings.SplitN(s.Nome, "&", 2)[0]}
			if p, err := s.Chave(`Properties\{83da6326-97a6-4088-9453-a1923f573b29}`); err == nil {
				d.Primeira = propData(p, "0064")
				d.Ultima = propData(p, "0066")
				d.Remocao = propData(p, "0067")
			}
			if d.Primeira.IsZero() {
				d.Primeira = s.Modificada
			}
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Primeira.Before(out[j].Primeira) })
	return out, err
}

// Chave percorre um caminho relativo a esta chave.
func (k *Chave) Chave(caminho string) (*Chave, error) {
	c := k
	for _, p := range strings.Split(caminho, `\`) {
		var err error
		if c, err = c.Subchave(p); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func propData(p *Chave, id string) time.Time {
	s, err := p.Subchave(id)
	if err != nil {
		return time.Time{}
	}
	vals, _ := s.Valores()
	for _, v := range vals {
		if len(v.Dados) == 8 {
			return filetime(binary.LittleEndian.Uint64(v.Dados))
		}
	}
	return time.Time{}
}
