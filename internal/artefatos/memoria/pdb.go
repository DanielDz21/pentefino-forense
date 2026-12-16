package memoria

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Leitor de PDB (o arquivo de símbolos da Microsoft), só do que a leitura da
// memória do Windows precisa: o endereço de alguns símbolos do kernel e a
// posição dos campos de algumas estruturas. O PDB do kernel é público (servidor
// de símbolos da Microsoft) e identificado pelo GUID gravado na imagem.
//
// O PDB inteiro tem dezenas de megabytes; o que fica guardado é o perfil
// (PerfilWindows), com algumas dezenas de números.

const (
	magicaMSF = "Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"

	lfModifier, lfPointer, lfFieldList, lfBitfield        = 0x1001, 0x1002, 0x1203, 0x1205
	lfIndex, lfEnumerate, lfArray, lfClass, lfStructure   = 0x1404, 0x1502, 0x1503, 0x1504, 0x1505
	lfUnion, lfEnum, lfMember, lfStMember, lfNestType     = 0x1506, 0x1507, 0x150d, 0x150e, 0x1510
	lfBClass, lfVFuncTab, lfOneMethod, lfMethod           = 0x1400, 0x1409, 0x1511, 0x150f
	sPub32                                                = 0x110e
	maxStreamsPDB, maxTiposPDB, maxBytesPDB, maxListasPDB = 1 << 16, 4 << 20, 1 << 30, 64
)

// PDB é um arquivo de símbolos aberto.
type PDB struct {
	b       []byte
	bloco   uint32
	streams [][]uint32 // blocos de cada stream
	tamanho []uint32

	GUID string // identificação no formato do servidor de símbolos: GUID e idade, em hexadecimal
	guid []byte

	tpi      []byte
	tipos    []uint32 // posição, em tpi, de cada registro a partir do índice 0x1000
	porNome  map[string]uint32
	simbolos map[string]uint32 // nome público -> RVA
}

// CampoPDB é a posição de um campo dentro de uma estrutura.
type CampoPDB struct {
	Deslocamento uint64 `json:"d"`
	Tamanho      uint64 `json:"t,omitempty"`
	Bit          uint8  `json:"b,omitempty"`  // primeiro bit, em campo de bits
	Bits         uint8  `json:"nb,omitempty"` // quantidade de bits; 0 se não for campo de bits
}

// PerfilWindows é o que a leitura da memória precisa saber de uma compilação
// do kernel do Windows.
type PerfilWindows struct {
	PDB      string              `json:"pdb"`
	GUID     string              `json:"guid"`
	Simbolos map[string]uint64   `json:"simbolos"` // RVA
	Campos   map[string]CampoPDB `json:"campos"`   // "_EPROCESS.UniqueProcessId"
	Tamanhos map[string]uint64   `json:"tamanhos"`
}

// camposDoPerfil são os campos que o perfil guarda. Os marcados com "?" podem
// faltar numa versão do Windows sem impedir a leitura.
var camposDoPerfil = []string{
	"_KPROCESS.DirectoryTableBase",
	"_EPROCESS.UniqueProcessId", "_EPROCESS.ActiveProcessLinks", "_EPROCESS.InheritedFromUniqueProcessId",
	"_EPROCESS.ImageFileName", "_EPROCESS.CreateTime", "_EPROCESS.ExitTime", "_EPROCESS.Peb", "_EPROCESS.VadRoot",
	"_EPROCESS.SeAuditProcessCreationInfo", "_EPROCESS.ActiveThreads",
	"_MMVAD_SHORT.StartingVpn", "_MMVAD_SHORT.EndingVpn", "_MMVAD_SHORT.StartingVpnHigh?", "_MMVAD_SHORT.EndingVpnHigh?",
	"_MMVAD_SHORT.u.VadFlags.Protection", "_MMVAD_SHORT.u.VadFlags.PrivateMemory",
	"_MMVAD.Subsection", "_SUBSECTION.ControlArea", "_CONTROL_AREA.FilePointer", "_FILE_OBJECT.FileName",
	"_RTL_BALANCED_NODE.Left", "_RTL_BALANCED_NODE.Right",
	"_PEB.ProcessParameters", "_RTL_USER_PROCESS_PARAMETERS.CommandLine", "_RTL_USER_PROCESS_PARAMETERS.ImagePathName",
	"_KLDR_DATA_TABLE_ENTRY.InLoadOrderLinks", "_KLDR_DATA_TABLE_ENTRY.DllBase", "_KLDR_DATA_TABLE_ENTRY.SizeOfImage",
	"_KLDR_DATA_TABLE_ENTRY.FullDllName", "_KLDR_DATA_TABLE_ENTRY.BaseDllName",
}

var simbolosDoPerfil = []string{"PsActiveProcessHead", "PsInitialSystemProcess", "PsLoadedModuleList"}

var estruturasDoPerfil = []string{"_EPROCESS", "_KPROCESS", "_MMVAD_SHORT", "_MMVAD", "_KLDR_DATA_TABLE_ENTRY"}

// LerPDB abre um PDB (formato MSF 7.00).
func LerPDB(b []byte) (*PDB, error) {
	if len(b) < 56 || string(b[:32]) != magicaMSF {
		return nil, errors.New("o arquivo não é um PDB (MSF 7.00)")
	}
	if len(b) > maxBytesPDB {
		return nil, errors.New("PDB grande demais")
	}
	le := func(o int) uint32 { return binary.LittleEndian.Uint32(b[o:]) }
	p := &PDB{b: b, bloco: le(32)}
	bytesDir, mapa := le(44), le(52)
	if p.bloco < 512 || p.bloco > 65536 || p.bloco&(p.bloco-1) != 0 || bytesDir == 0 || uint64(bytesDir) > uint64(len(b)) {
		return nil, errors.New("cabeçalho de PDB inválido")
	}
	// o diretório de streams está espalhado em blocos; a lista deles fica no bloco "mapa"
	nDir := (bytesDir + p.bloco - 1) / p.bloco
	lista, err := p.bytesDe(uint64(mapa)*uint64(p.bloco), uint64(nDir)*4)
	if err != nil {
		return nil, err
	}
	blocosDir := make([]uint32, nDir)
	for i := range blocosDir {
		blocosDir[i] = binary.LittleEndian.Uint32(lista[4*i:])
	}
	dir, err := p.juntar(blocosDir, bytesDir)
	if err != nil {
		return nil, err
	}
	if len(dir) < 4 {
		return nil, errors.New("diretório de PDB vazio")
	}
	n := binary.LittleEndian.Uint32(dir)
	if n == 0 || n > maxStreamsPDB || uint64(4+4*n) > uint64(len(dir)) {
		return nil, errors.New("diretório de PDB inválido")
	}
	pos := uint64(4 + 4*n)
	for i := uint32(0); i < n; i++ {
		tam := binary.LittleEndian.Uint32(dir[4+4*i:])
		if tam == 0xffffffff {
			tam = 0
		}
		nb := uint64((uint64(tam) + uint64(p.bloco) - 1) / uint64(p.bloco))
		if pos+4*nb > uint64(len(dir)) {
			return nil, errors.New("diretório de PDB cortado")
		}
		bl := make([]uint32, nb)
		for k := range bl {
			bl[k] = binary.LittleEndian.Uint32(dir[pos+4*uint64(k):])
		}
		pos += 4 * nb
		p.streams, p.tamanho = append(p.streams, bl), append(p.tamanho, tam)
	}
	if err := p.lerIdentidade(); err != nil {
		return nil, err
	}
	if err := p.lerTipos(); err != nil {
		return nil, err
	}
	if err := p.lerSimbolos(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *PDB) bytesDe(pos, n uint64) ([]byte, error) {
	if pos > uint64(len(p.b)) || n > uint64(len(p.b))-pos {
		return nil, errors.New("PDB cortado")
	}
	return p.b[pos : pos+n], nil
}

func (p *PDB) juntar(blocos []uint32, tam uint32) ([]byte, error) {
	out := make([]byte, 0, tam)
	for _, bl := range blocos {
		falta := uint64(tam) - uint64(len(out))
		if falta == 0 {
			break
		}
		if falta > uint64(p.bloco) {
			falta = uint64(p.bloco)
		}
		t, err := p.bytesDe(uint64(bl)*uint64(p.bloco), falta)
		if err != nil {
			return nil, err
		}
		out = append(out, t...)
	}
	if uint32(len(out)) != tam {
		return nil, errors.New("stream de PDB cortada")
	}
	return out, nil
}

func (p *PDB) stream(i int) ([]byte, error) {
	if i < 0 || i >= len(p.streams) {
		return nil, fmt.Errorf("o PDB não tem a stream %d", i)
	}
	return p.juntar(p.streams[i], p.tamanho[i])
}

// IdentidadePDB monta a identificação usada pelo servidor de símbolos: o GUID
// (como aparece na memória, 16 bytes) e a idade.
func IdentidadePDB(guid []byte, idade uint32) string {
	if len(guid) != 16 {
		return ""
	}
	return fmt.Sprintf("%08X%04X%04X%X%X", binary.LittleEndian.Uint32(guid), binary.LittleEndian.Uint16(guid[4:]),
		binary.LittleEndian.Uint16(guid[6:]), guid[8:16], idade)
}

func (p *PDB) lerIdentidade() error {
	s, err := p.stream(1)
	if err != nil {
		return err
	}
	if len(s) < 28 {
		return errors.New("PDB sem identificação")
	}
	p.guid = append([]byte{}, s[12:28]...)
	return nil
}

func (p *PDB) lerTipos() error {
	s, err := p.stream(2)
	if err != nil {
		return err
	}
	if len(s) < 56 {
		return errors.New("PDB sem tipos")
	}
	cab, ini, fim, bytesTipos := binary.LittleEndian.Uint32(s[4:]), binary.LittleEndian.Uint32(s[8:]), binary.LittleEndian.Uint32(s[12:]), binary.LittleEndian.Uint32(s[16:])
	if ini != 0x1000 || fim < ini || fim-ini > maxTiposPDB || uint64(cab) > uint64(len(s)) || uint64(bytesTipos) > uint64(len(s))-uint64(cab) {
		return errors.New("cabeçalho de tipos do PDB inválido")
	}
	p.tpi = s[cab : cab+bytesTipos]
	p.porNome = map[string]uint32{}
	for pos := uint32(0); pos+4 <= uint32(len(p.tpi)) && uint32(len(p.tipos)) < fim-ini; {
		tam := uint32(binary.LittleEndian.Uint16(p.tpi[pos:]))
		if tam < 2 || uint64(pos)+2+uint64(tam) > uint64(len(p.tpi)) {
			return errors.New("registro de tipo do PDB cortado")
		}
		id := uint32(len(p.tipos)) + 0x1000
		p.tipos = append(p.tipos, pos)
		// estrutura ou união completa (não a declaração antecipada) entra no índice por nome
		if _, _, nome, adiantada, ok := p.estrutura(id); ok && !adiantada && nome != "" {
			p.porNome[nome] = id
		}
		pos += 2 + tam
	}
	return nil
}

// registro devolve a espécie e o corpo de um tipo.
func (p *PDB) registro(id uint32) (uint16, []byte) {
	if id < 0x1000 || id-0x1000 >= uint32(len(p.tipos)) {
		return 0, nil
	}
	pos := p.tipos[id-0x1000]
	tam := uint32(binary.LittleEndian.Uint16(p.tpi[pos:]))
	return binary.LittleEndian.Uint16(p.tpi[pos+2:]), p.tpi[pos+4 : pos+2+tam]
}

// numero lê um valor numérico de tamanho variável e diz quantos bytes ocupou.
func numero(b []byte) (uint64, int, bool) {
	if len(b) < 2 {
		return 0, 0, false
	}
	v := binary.LittleEndian.Uint16(b)
	if v < 0x8000 {
		return uint64(v), 2, true
	}
	n := map[uint16]int{0x8000: 1, 0x8001: 2, 0x8002: 2, 0x8003: 4, 0x8004: 4, 0x8009: 8, 0x800a: 8}[v]
	if n == 0 || len(b) < 2+n {
		return 0, 0, false
	}
	var x uint64
	for i := n - 1; i >= 0; i-- {
		x = x<<8 | uint64(b[2+i])
	}
	return x, 2 + n, true
}

func textoC(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// estrutura interpreta um registro de struct, class ou union.
func (p *PDB) estrutura(id uint32) (campos uint32, tam uint64, nome string, adiantada, ok bool) {
	esp, c := p.registro(id)
	var resto []byte
	switch esp {
	case lfStructure, lfClass:
		if len(c) < 16 {
			return
		}
		resto = c[16:]
	case lfUnion:
		if len(c) < 8 {
			return
		}
		resto = c[8:]
	default:
		return
	}
	t, n, okn := numero(resto)
	if !okn {
		return
	}
	return binary.LittleEndian.Uint32(c[4:]), t, textoC(resto[n:]), binary.LittleEndian.Uint16(c[2:])&0x80 != 0, true
}

// definicao troca uma declaração antecipada pela estrutura completa de mesmo nome.
func (p *PDB) definicao(id uint32) uint32 {
	if _, _, nome, adiantada, ok := p.estrutura(id); ok && adiantada {
		if d, tem := p.porNome[nome]; tem {
			return d
		}
	}
	return id
}

// semModificador tira const/volatile de um tipo.
func (p *PDB) semModificador(id uint32) uint32 {
	for i := 0; i < 8; i++ {
		esp, c := p.registro(id)
		if esp != lfModifier || len(c) < 4 {
			break
		}
		id = binary.LittleEndian.Uint32(c)
	}
	return id
}

// tamanhoDe calcula o tamanho em bytes de um tipo; 0 se não souber.
func (p *PDB) tamanhoDe(id uint32, nivel int) uint64 {
	if nivel > maxAninhamento {
		return 0
	}
	if id < 0x1000 {
		switch (id >> 8) & 0xf { // ponteiro para tipo básico
		case 0:
		case 6:
			return 8
		default:
			return 4
		}
		switch id & 0xff {
		case 0x10, 0x20, 0x68, 0x69, 0x70, 0x30:
			return 1
		case 0x11, 0x21, 0x71, 0x72, 0x73, 0x7a:
			return 2
		case 0x12, 0x22, 0x74, 0x75, 0x40, 0x08, 0x7b:
			return 4
		case 0x13, 0x23, 0x76, 0x77, 0x41:
			return 8
		}
		return 0
	}
	id = p.definicao(p.semModificador(id))
	if id < 0x1000 {
		return p.tamanhoDe(id, nivel+1)
	}
	esp, c := p.registro(id)
	switch esp {
	case lfPointer:
		if len(c) >= 8 {
			return uint64(binary.LittleEndian.Uint32(c[4:]) >> 13 & 0x3f)
		}
	case lfStructure, lfClass, lfUnion:
		_, t, _, _, _ := p.estrutura(id)
		return t
	case lfArray:
		if len(c) >= 10 {
			t, _, _ := numero(c[8:])
			return t
		}
	case lfEnum:
		if len(c) >= 8 {
			return p.tamanhoDe(binary.LittleEndian.Uint32(c[4:]), nivel+1)
		}
	case lfBitfield:
		if len(c) >= 4 {
			return p.tamanhoDe(binary.LittleEndian.Uint32(c), nivel+1)
		}
	}
	return 0
}

// membro procura um campo pelo nome na lista de campos de uma estrutura.
func (p *PDB) membro(lista uint32, nome string) (desl uint64, tipo uint32, ok bool) {
	for volta := 0; volta < maxListasPDB; volta++ {
		esp, c := p.registro(lista)
		if esp != lfFieldList {
			return
		}
		seguinte := uint32(0)
		for len(c) >= 4 {
			switch binary.LittleEndian.Uint16(c) {
			case lfMember:
				if len(c) < 10 {
					return
				}
				d, n, okn := numero(c[8:])
				if !okn {
					return
				}
				nm := textoC(c[8+n:])
				if nm == nome {
					return d, binary.LittleEndian.Uint32(c[4:]), true
				}
				c = c[8+n+len(nm):]
				if len(c) > 0 {
					c = c[1:] // o zero do fim do nome
				}
			case lfIndex:
				if len(c) < 8 {
					return
				}
				seguinte = binary.LittleEndian.Uint32(c[4:])
				c = nil
			case lfEnumerate:
				_, n, okn := numero(c[4:])
				if !okn {
					return
				}
				nm := textoC(c[4+n:])
				c = c[4+n+len(nm):]
				if len(c) > 0 {
					c = c[1:]
				}
			case lfStMember, lfNestType:
				if len(c) < 8 {
					return
				}
				nm := textoC(c[8:])
				c = c[8+len(nm):]
				if len(c) > 0 {
					c = c[1:]
				}
			default: // espécie que as estruturas do kernel não usam: para por aqui
				return
			}
			for len(c) > 0 && c[0] >= 0xf0 { // enchimento até o alinhamento
				c = c[1:]
			}
		}
		if seguinte == 0 {
			return
		}
		lista = seguinte
	}
	return
}

// Campo localiza um campo; o caminho pode descer por estruturas aninhadas
// ("u.VadFlags.Protection").
func (p *PDB) Campo(estrutura, caminho string) (CampoPDB, error) {
	id, ok := p.porNome[estrutura]
	if !ok {
		return CampoPDB{}, fmt.Errorf("o PDB não tem a estrutura %s", estrutura)
	}
	var c CampoPDB
	partes := strings.Split(caminho, ".")
	for i, parte := range partes {
		id = p.definicao(p.semModificador(id))
		lista, _, _, _, ok := p.estrutura(id)
		if !ok {
			return CampoPDB{}, fmt.Errorf("%s.%s: %q não é estrutura", estrutura, caminho, strings.Join(partes[:i], "."))
		}
		d, tipo, ok := p.membro(lista, parte)
		if !ok {
			return CampoPDB{}, fmt.Errorf("o PDB não tem o campo %s.%s", estrutura, caminho)
		}
		c.Deslocamento += d
		id = tipo
	}
	if esp, r := p.registro(p.semModificador(id)); esp == lfBitfield && len(r) >= 6 {
		c.Bits, c.Bit = r[4], r[5]
		if c.Bits == 0 || uint16(c.Bit)+uint16(c.Bits) > 64 {
			return CampoPDB{}, fmt.Errorf("%s.%s: campo de bits inválido", estrutura, caminho)
		}
	}
	c.Tamanho = p.tamanhoDe(id, 0)
	return c, nil
}

// Tamanho devolve o tamanho de uma estrutura.
func (p *PDB) Tamanho(estrutura string) (uint64, bool) {
	id, ok := p.porNome[estrutura]
	if !ok {
		return 0, false
	}
	_, t, _, _, _ := p.estrutura(id)
	return t, true
}

// lerSimbolos monta nome -> RVA dos símbolos públicos.
func (p *PDB) lerSimbolos() error {
	p.simbolos = map[string]uint32{}
	dbi, err := p.stream(3)
	if err != nil {
		return err
	}
	if len(dbi) < 64 {
		return errors.New("PDB sem a tabela de módulos (DBI)")
	}
	i32 := func(o int) uint64 {
		v := int32(binary.LittleEndian.Uint32(dbi[o:]))
		if v < 0 {
			return uint64(len(dbi)) + 1 // força o erro de limite abaixo
		}
		return uint64(v)
	}
	// a idade que identifica o PDB é a da tabela de módulos: é a que o executável guarda
	p.GUID = IdentidadePDB(p.guid, binary.LittleEndian.Uint32(dbi[8:]))
	registros := int(binary.LittleEndian.Uint16(dbi[20:]))
	// o cabeçalho opcional de depuração vem depois de seis blocos de tamanho variável
	posOpc := 64 + i32(24) + i32(28) + i32(32) + i32(36) + i32(40) + i32(52)
	tamOpc := i32(48)
	if posOpc > uint64(len(dbi)) || tamOpc > uint64(len(dbi))-posOpc || tamOpc < 12 {
		return errors.New("PDB sem o cabeçalho de seções")
	}
	secoes, err := p.stream(int(binary.LittleEndian.Uint16(dbi[posOpc+10:]))) // o sexto índice é o dos cabeçalhos de seção
	if err != nil {
		return err
	}
	var bases []uint32
	for o := 0; o+40 <= len(secoes); o += 40 {
		bases = append(bases, binary.LittleEndian.Uint32(secoes[o+12:]))
	}
	rec, err := p.stream(registros)
	if err != nil {
		return err
	}
	for pos := 0; pos+4 <= len(rec); {
		tam := int(binary.LittleEndian.Uint16(rec[pos:]))
		if tam < 2 || pos+2+tam > len(rec) {
			break
		}
		if binary.LittleEndian.Uint16(rec[pos+2:]) == sPub32 && tam >= 12 {
			c := rec[pos+4 : pos+2+tam]
			seg := int(binary.LittleEndian.Uint16(c[8:]))
			if seg >= 1 && seg <= len(bases) {
				p.simbolos[textoC(c[10:])] = bases[seg-1] + binary.LittleEndian.Uint32(c[4:])
			}
		}
		pos += 2 + tam
	}
	return nil
}

// Simbolo devolve o RVA de um símbolo público.
func (p *PDB) Simbolo(nome string) (uint32, bool) {
	v, ok := p.simbolos[nome]
	return v, ok
}

// Perfil extrai do PDB o que a leitura da memória usa. Dá erro se faltar
// símbolo ou campo obrigatório: perfil pela metade faria a leitura chutar.
func (p *PDB) Perfil() (*PerfilWindows, error) {
	pf := &PerfilWindows{PDB: "ntkrnlmp.pdb", GUID: p.GUID, Simbolos: map[string]uint64{}, Campos: map[string]CampoPDB{}, Tamanhos: map[string]uint64{}}
	for _, s := range simbolosDoPerfil {
		v, ok := p.Simbolo(s)
		if !ok {
			return nil, fmt.Errorf("o PDB não tem o símbolo %s (não é o PDB do kernel?)", s)
		}
		pf.Simbolos[s] = uint64(v)
	}
	for _, nome := range camposDoPerfil {
		opcional := strings.HasSuffix(nome, "?")
		nome = strings.TrimSuffix(nome, "?")
		est, campo, _ := strings.Cut(nome, ".")
		c, err := p.Campo(est, campo)
		if err != nil {
			if opcional {
				continue
			}
			return nil, err
		}
		pf.Campos[nome] = c
	}
	for _, e := range estruturasDoPerfil {
		if t, ok := p.Tamanho(e); ok {
			pf.Tamanhos[e] = t
		}
	}
	return pf, pf.Conferir()
}

// Conferir recusa perfil incompleto ou com números impossíveis.
func (pf *PerfilWindows) Conferir() error {
	if pf == nil || pf.GUID == "" {
		return errors.New("perfil sem identificação do kernel")
	}
	for _, s := range simbolosDoPerfil {
		if v := pf.Simbolos[s]; v == 0 || v > 1<<31 {
			return fmt.Errorf("perfil sem o símbolo %s", s)
		}
	}
	for _, nome := range camposDoPerfil {
		if strings.HasSuffix(nome, "?") {
			continue
		}
		c, ok := pf.Campos[nome]
		if !ok || c.Deslocamento > 1<<16 || uint16(c.Bit)+uint16(c.Bits) > 64 {
			return fmt.Errorf("perfil sem o campo %s", nome)
		}
	}
	return nil
}

// LerPerfilWindows lê um perfil guardado em JSON.
func LerPerfilWindows(b []byte) (*PerfilWindows, error) {
	var pf PerfilWindows
	if err := json.Unmarshal(b, &pf); err != nil {
		return nil, fmt.Errorf("perfil de símbolos inválido: %w", err)
	}
	return &pf, pf.Conferir()
}
