// Package registro lê hives do registro do Windows (formato regf) sem usar a
// API do Windows, inclusive aplicando os logs de transação (.LOG1/.LOG2) de
// hives "sujos", e interpreta artefatos de execução e persistência.
package registro

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"
)

const inicioBins = 4096

// ErrNaoEncontrada indica chave ou valor inexistente.
var ErrNaoEncontrada = errors.New("não encontrada")

// Hive é um arquivo de registro carregado em memória.
type Hive struct {
	b          []byte
	raiz       int
	Sujo       bool   // números de sequência diferentes: havia transações pendentes
	LogsUsados int    // entradas de log aplicadas
	Nome       string // nome gravado no cabeçalho (ex.: \??\C:\Windows\System32\config\SYSTEM)
}

// Abrir interpreta o conteúdo de um hive. Os logs (opcionais) são aplicados
// quando o hive está sujo; logs inválidos são ignorados.
func Abrir(b []byte, logs ...[]byte) (*Hive, error) {
	if len(b) < inicioBins+32 || string(b[:4]) != "regf" {
		return nil, errors.New("não é um hive do registro (assinatura regf ausente)")
	}
	le := binary.LittleEndian
	h := &Hive{b: b, raiz: int(le.Uint32(b[0x24:]))}
	h.Nome = utf16z(b[0x30 : 0x30+64])
	seq1, seq2 := le.Uint32(b[4:]), le.Uint32(b[8:])
	h.Sujo = seq1 != seq2
	if h.Sujo && len(logs) > 0 {
		h.b = append([]byte(nil), b...) // não altera o buffer do chamador
		h.LogsUsados = h.aplicarLogs(seq2, logs)
	}
	if _, err := h.nk(h.raiz); err != nil {
		return nil, fmt.Errorf("chave raiz inválida: %w", err)
	}
	return h, nil
}

// celula devolve os dados de uma célula (sem o campo de tamanho).
func (h *Hive) celula(off int) ([]byte, error) {
	p := inicioBins + off
	if off < 0 || p+4 > len(h.b) {
		return nil, fmt.Errorf("célula 0x%x fora do hive", off)
	}
	tam := int(int32(binary.LittleEndian.Uint32(h.b[p:])))
	if tam < 0 {
		tam = -tam
	}
	if tam < 8 || p+tam > len(h.b) {
		return nil, fmt.Errorf("célula 0x%x com tamanho inválido", off)
	}
	return h.b[p+4 : p+tam], nil
}

// Chave é uma chave do registro.
type Chave struct {
	h          *Hive
	Nome       string
	Modificada time.Time
	nSub       int
	subOff     int
	nVal       int
	valOff     int
	off        int
}

func (h *Hive) nk(off int) (*Chave, error) {
	c, err := h.celula(off)
	if err != nil {
		return nil, err
	}
	if len(c) < 76 || string(c[:2]) != "nk" {
		return nil, fmt.Errorf("célula 0x%x não é uma chave (nk)", off)
	}
	le := binary.LittleEndian
	k := &Chave{h: h, off: off, Modificada: filetime(le.Uint64(c[4:])),
		nSub: int(le.Uint32(c[20:])), subOff: int(int32(le.Uint32(c[28:]))),
		nVal: int(le.Uint32(c[36:])), valOff: int(int32(le.Uint32(c[40:])))}
	n := int(le.Uint16(c[72:]))
	if 76+n > len(c) {
		return nil, errors.New("nome da chave além da célula")
	}
	if le.Uint16(c[2:])&0x20 != 0 {
		k.Nome = latin1(c[76 : 76+n])
	} else {
		k.Nome = utf16s(c[76 : 76+n])
	}
	return k, nil
}

// Raiz devolve a chave raiz do hive.
func (h *Hive) Raiz() *Chave {
	k, _ := h.nk(h.raiz)
	return k
}

// Chave percorre um caminho separado por \ a partir da raiz (sem diferenciar maiúsculas).
func (h *Hive) Chave(caminho string) (*Chave, error) {
	k := h.Raiz()
	for _, parte := range strings.Split(strings.Trim(caminho, `\`), `\`) {
		if parte == "" {
			continue
		}
		var err error
		if k, err = k.Subchave(parte); err != nil {
			return nil, fmt.Errorf("%s: %w", caminho, err)
		}
	}
	return k, nil
}

// Subchaves devolve as subchaves diretas.
func (k *Chave) Subchaves() ([]*Chave, error) {
	if k.nSub == 0 || k.subOff < 0 {
		return nil, nil
	}
	var out []*Chave
	err := k.h.lista(k.subOff, 0, func(off int) error {
		c, err := k.h.nk(off)
		if err != nil {
			return err
		}
		out = append(out, c)
		if len(out) > 1_000_000 {
			return errors.New("subchaves demais")
		}
		return nil
	})
	return out, err
}

func (h *Hive) lista(off, prof int, fn func(int) error) error {
	if prof > 8 {
		return errors.New("listas de subchaves aninhadas demais")
	}
	c, err := h.celula(off)
	if err != nil {
		return err
	}
	if len(c) < 4 {
		return errors.New("lista de subchaves truncada")
	}
	le := binary.LittleEndian
	n := int(le.Uint16(c[2:]))
	switch string(c[:2]) {
	case "lf", "lh":
		if 4+8*n > len(c) {
			return errors.New("lista lf/lh truncada")
		}
		for i := 0; i < n; i++ {
			if err := fn(int(le.Uint32(c[4+8*i:]))); err != nil {
				return err
			}
		}
	case "li", "ri":
		if 4+4*n > len(c) {
			return errors.New("lista li/ri truncada")
		}
		for i := 0; i < n; i++ {
			o := int(le.Uint32(c[4+4*i:]))
			if string(c[:2]) == "ri" {
				if err := h.lista(o, prof+1, fn); err != nil {
					return err
				}
			} else if err := fn(o); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("lista de subchaves desconhecida %q", c[:2])
	}
	return nil
}

// Subchave procura uma subchave pelo nome.
func (k *Chave) Subchave(nome string) (*Chave, error) {
	subs, err := k.Subchaves()
	if err != nil {
		return nil, err
	}
	for _, s := range subs {
		if strings.EqualFold(s.Nome, nome) {
			return s, nil
		}
	}
	return nil, ErrNaoEncontrada
}

// Tipos de valor.
const (
	RegNone     = 0
	RegSZ       = 1
	RegExpandSZ = 2
	RegBinary   = 3
	RegDWORD    = 4
	RegDWORDBE  = 5
	RegLink     = 6
	RegMultiSZ  = 7
	RegQWORD    = 11
)

// Valor é um valor de uma chave.
type Valor struct {
	Nome  string
	Tipo  uint32
	Dados []byte
}

// Valores devolve os valores da chave.
func (k *Chave) Valores() ([]*Valor, error) {
	if k.nVal == 0 || k.valOff < 0 {
		return nil, nil
	}
	lst, err := k.h.celula(k.valOff)
	if err != nil {
		return nil, err
	}
	if 4*k.nVal > len(lst) {
		return nil, errors.New("lista de valores truncada")
	}
	le := binary.LittleEndian
	out := make([]*Valor, 0, k.nVal)
	for i := 0; i < k.nVal; i++ {
		v, err := k.h.vk(int(le.Uint32(lst[4*i:])))
		if err != nil {
			return out, err
		}
		out = append(out, v)
	}
	return out, nil
}

// Valor procura um valor pelo nome ("" = valor padrão).
func (k *Chave) Valor(nome string) (*Valor, error) {
	vs, err := k.Valores()
	if err != nil {
		return nil, err
	}
	for _, v := range vs {
		if strings.EqualFold(v.Nome, nome) {
			return v, nil
		}
	}
	return nil, ErrNaoEncontrada
}

// Texto devolve o valor como texto (string vazia se ausente).
func (k *Chave) Texto(nome string) string {
	v, err := k.Valor(nome)
	if err != nil {
		return ""
	}
	return v.Texto()
}

func (h *Hive) vk(off int) (*Valor, error) {
	c, err := h.celula(off)
	if err != nil {
		return nil, err
	}
	if len(c) < 20 || string(c[:2]) != "vk" {
		return nil, fmt.Errorf("célula 0x%x não é um valor (vk)", off)
	}
	le := binary.LittleEndian
	n := int(le.Uint16(c[2:]))
	tam := le.Uint32(c[4:])
	dOff := int(le.Uint32(c[8:]))
	v := &Valor{Tipo: le.Uint32(c[12:])}
	if 20+n > len(c) {
		return nil, errors.New("nome do valor além da célula")
	}
	if le.Uint16(c[16:])&1 != 0 {
		v.Nome = latin1(c[20 : 20+n])
	} else {
		v.Nome = utf16s(c[20 : 20+n])
	}
	switch {
	case tam&0x80000000 != 0: // dados dentro do próprio vk
		t := int(tam & 0x7FFFFFFF)
		if t > 4 {
			t = 4
		}
		v.Dados = append([]byte(nil), c[8:8+t]...)
	case tam == 0:
	default:
		d, err := h.celula(dOff)
		if err != nil {
			return v, err
		}
		if tam > 16344 && len(d) >= 8 && string(d[:2]) == "db" {
			v.Dados, err = h.bigData(d, int(tam))
			if err != nil {
				return v, err
			}
		} else {
			if int(tam) > len(d) {
				return v, errors.New("dados do valor além da célula")
			}
			v.Dados = d[:tam]
		}
	}
	return v, nil
}

func (h *Hive) bigData(d []byte, tam int) ([]byte, error) {
	le := binary.LittleEndian
	n := int(le.Uint16(d[2:]))
	lst, err := h.celula(int(le.Uint32(d[4:])))
	if err != nil {
		return nil, err
	}
	if 4*n > len(lst) {
		return nil, errors.New("lista de segmentos truncada")
	}
	out := make([]byte, 0, tam)
	for i := 0; i < n && len(out) < tam; i++ {
		seg, err := h.celula(int(le.Uint32(lst[4*i:])))
		if err != nil {
			return nil, err
		}
		falta := tam - len(out)
		if len(seg) > 16344 {
			seg = seg[:16344]
		}
		if len(seg) > falta {
			seg = seg[:falta]
		}
		out = append(out, seg...)
	}
	return out, nil
}

// Texto formata o valor conforme o tipo.
func (v *Valor) Texto() string {
	le := binary.LittleEndian
	switch v.Tipo {
	case RegSZ, RegExpandSZ, RegLink:
		return utf16z(v.Dados)
	case RegMultiSZ:
		var ps []string
		for _, s := range strings.Split(utf16s(v.Dados), "\x00") {
			if s != "" {
				ps = append(ps, s)
			}
		}
		return strings.Join(ps, "; ")
	case RegDWORD:
		if len(v.Dados) >= 4 {
			return fmt.Sprint(le.Uint32(v.Dados))
		}
	case RegDWORDBE:
		if len(v.Dados) >= 4 {
			return fmt.Sprint(binary.BigEndian.Uint32(v.Dados))
		}
	case RegQWORD:
		if len(v.Dados) >= 8 {
			return fmt.Sprint(le.Uint64(v.Dados))
		}
	}
	return fmt.Sprintf("%X", v.Dados)
}

// Uint devolve DWORD/QWORD como número (0 se não for numérico).
func (v *Valor) Uint() uint64 {
	switch {
	case (v.Tipo == RegDWORD || v.Tipo == RegBinary) && len(v.Dados) == 4:
		return uint64(binary.LittleEndian.Uint32(v.Dados))
	case v.Tipo == RegDWORDBE && len(v.Dados) >= 4:
		return uint64(binary.BigEndian.Uint32(v.Dados))
	case len(v.Dados) >= 8 && (v.Tipo == RegQWORD || v.Tipo == RegBinary):
		return binary.LittleEndian.Uint64(v.Dados)
	case len(v.Dados) >= 4:
		return uint64(binary.LittleEndian.Uint32(v.Dados))
	}
	return 0
}

func filetime(v uint64) time.Time {
	const epoca = 116444736000000000
	if v <= epoca || v > 0x7FFFFFFFFFFFFFFF {
		return time.Time{}
	}
	d := v - epoca
	return time.Unix(int64(d/1e7), int64(d%1e7)*100).UTC()
}

func utf16s(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func utf16z(b []byte) string {
	s := utf16s(b)
	if i := strings.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	return s
}

func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}
