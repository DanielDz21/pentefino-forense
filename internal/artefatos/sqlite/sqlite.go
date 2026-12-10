// Package sqlite lê tabelas de bancos SQLite 3 sem abrir o banco com o motor
// do SQLite: só leitura, sem tocar no arquivo, tolerante a banco copiado em
// uso e aplicando as páginas confirmadas do arquivo -wal. É o que a análise
// precisa para o histórico dos navegadores; não executa SQL.
package sqlite

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	magica        = "SQLite format 3\x00"
	maxNiveis     = 40
	maxPaginas    = 1 << 26
	maxRegistro   = 256 << 20
	folhaTabela   = 13
	internoTabela = 5
)

// Tabela descreve uma tabela do esquema.
type Tabela struct {
	Nome    string
	Raiz    uint32
	SQL     string
	Colunas []Coluna
}

// Coluna de uma tabela, na ordem do CREATE TABLE.
type Coluna struct {
	Nome string
	// ChaveRowid indica coluna INTEGER PRIMARY KEY: o valor é o próprio rowid.
	ChaveRowid bool
	// Real indica afinidade REAL: o SQLite grava números inteiros como
	// inteiro para poupar espaço e os devolve como ponto flutuante.
	Real bool
	// Padrao é o valor DEFAULT (texto ou número), usado nas linhas gravadas
	// antes de a coluna ser acrescentada com ALTER TABLE.
	Padrao any
}

// Banco é um arquivo SQLite aberto para leitura.
type Banco struct {
	r          io.ReaderAt
	tam        int64
	pagina     int
	util       int // bytes úteis por página (sem a área reservada)
	utf16      int // 0 = UTF-8, 2 = UTF-16LE, 3 = UTF-16BE
	wal        map[uint32][]byte
	QuadrosWAL int // quadros do -wal aplicados
	tabelas    map[string]Tabela
}

var errCorrompido = errors.New("banco SQLite corrompido")

// Abrir lê o cabeçalho e o esquema. wal é o conteúdo do arquivo "-wal" que
// acompanha o banco (nil se não houver).
func Abrir(r io.ReaderAt, tam int64, wal []byte) (*Banco, error) {
	cab := make([]byte, 100)
	if _, err := r.ReadAt(cab, 0); err != nil || string(cab[:16]) != magica {
		return nil, errors.New("não é um banco SQLite 3")
	}
	b := &Banco{r: r, tam: tam, wal: map[uint32][]byte{}}
	b.pagina = int(binary.BigEndian.Uint16(cab[16:]))
	if b.pagina == 1 {
		b.pagina = 65536
	}
	if b.pagina < 512 || b.pagina&(b.pagina-1) != 0 {
		return nil, errCorrompido
	}
	b.util = b.pagina - int(cab[20])
	if b.util < 480 {
		return nil, errCorrompido
	}
	b.aplicarWAL(wal)
	// O cabeçalho pode ter sido reescrito no -wal.
	if p, ok := b.wal[1]; ok && len(p) >= 100 {
		cab = p[:100]
	}
	switch binary.BigEndian.Uint32(cab[56:]) {
	case 2:
		b.utf16 = 2
	case 3:
		b.utf16 = 3
	}
	b.tabelas = map[string]Tabela{}
	err := b.percorrer(1, func(_ int64, v []any) error {
		if len(v) < 5 {
			return nil
		}
		tipo, _ := v[0].(string)
		nome, _ := v[1].(string)
		raiz, _ := v[3].(int64)
		sql, _ := v[4].(string)
		if tipo == "table" && raiz > 0 {
			b.tabelas[strings.ToLower(nome)] = Tabela{Nome: nome, Raiz: uint32(raiz), SQL: sql, Colunas: colunas(sql)}
		}
		return nil
	})
	if err != nil && len(b.tabelas) == 0 {
		return nil, err
	}
	return b, nil
}

// aplicarWAL guarda, para cada página, o quadro mais recente do -wal que
// pertence a uma transação confirmada. Quadros de gerações anteriores (sal
// diferente) ou com soma de verificação errada encerram a leitura.
func (b *Banco) aplicarWAL(wal []byte) {
	if len(wal) < 32 {
		return
	}
	be := binary.BigEndian
	mag := be.Uint32(wal)
	if mag != 0x377f0682 && mag != 0x377f0683 {
		return
	}
	if int(be.Uint32(wal[8:])) != b.pagina && !(b.pagina == 65536 && be.Uint32(wal[8:]) == 65536) {
		return
	}
	var ordem binary.ByteOrder = binary.LittleEndian
	if mag == 0x377f0683 {
		ordem = binary.BigEndian
	}
	soma := func(s0, s1 uint32, d []byte) (uint32, uint32) {
		for i := 0; i+8 <= len(d); i += 8 {
			s0 += ordem.Uint32(d[i:]) + s1
			s1 += ordem.Uint32(d[i+4:]) + s0
		}
		return s0, s1
	}
	s0, s1 := soma(0, 0, wal[:24])
	if s0 != be.Uint32(wal[24:]) || s1 != be.Uint32(wal[28:]) {
		return
	}
	sal := string(wal[16:24])
	pendentes := map[uint32][]byte{}
	n := 0
	for pos := 32; pos+24+b.pagina <= len(wal); pos += 24 + b.pagina {
		q := wal[pos : pos+24]
		dados := wal[pos+24 : pos+24+b.pagina]
		if string(q[8:16]) != sal {
			break
		}
		s0, s1 = soma(s0, s1, q[:8])
		s0, s1 = soma(s0, s1, dados)
		if s0 != be.Uint32(q[16:]) || s1 != be.Uint32(q[20:]) {
			break
		}
		pendentes[be.Uint32(q)] = dados
		n++
		if be.Uint32(q[4:]) != 0 { // quadro de confirmação
			for p, d := range pendentes {
				b.wal[p] = d
			}
			pendentes = map[uint32][]byte{}
			b.QuadrosWAL = n
		}
	}
}

func (b *Banco) lerPagina(n uint32) ([]byte, error) {
	if n == 0 || n > maxPaginas {
		return nil, errCorrompido
	}
	if p, ok := b.wal[n]; ok {
		return p, nil
	}
	p := make([]byte, b.pagina)
	if _, err := b.r.ReadAt(p, int64(n-1)*int64(b.pagina)); err != nil {
		return nil, fmt.Errorf("página %d fora do arquivo: %w", n, errCorrompido)
	}
	return p, nil
}

// Tabelas devolve as tabelas do esquema, pelo nome em minúsculas.
func (b *Banco) Tabelas() map[string]Tabela { return b.tabelas }

// Linhas percorre a tabela e entrega cada linha como mapa coluna → valor
// (nil, int64, float64, string ou []byte). Colunas acrescentadas depois que a
// linha foi gravada vêm como nil.
func (b *Banco) Linhas(tabela string, fn func(rowid int64, linha map[string]any) error) error {
	t, ok := b.tabelas[strings.ToLower(tabela)]
	if !ok {
		return fmt.Errorf("tabela %s não existe", tabela)
	}
	return b.percorrer(t.Raiz, func(rowid int64, v []any) error {
		m := make(map[string]any, len(t.Colunas))
		for i, c := range t.Colunas {
			switch {
			case c.ChaveRowid:
				m[c.Nome] = rowid
			case i < len(v):
				m[c.Nome] = v[i]
				if n, ok := v[i].(int64); ok && c.Real {
					m[c.Nome] = float64(n)
				}
			default:
				m[c.Nome] = c.Padrao
			}
		}
		return fn(rowid, m)
	})
}

// percorrer visita as folhas da árvore B de uma tabela, em ordem de rowid.
func (b *Banco) percorrer(raiz uint32, fn func(int64, []any) error) error {
	visitadas := map[uint32]bool{}
	var descer func(n uint32, nivel int) error
	descer = func(n uint32, nivel int) error {
		if nivel > maxNiveis || visitadas[n] {
			return errCorrompido
		}
		visitadas[n] = true
		p, err := b.lerPagina(n)
		if err != nil {
			return err
		}
		ini := 0
		if n == 1 {
			ini = 100
		}
		if ini+12 > len(p) {
			return errCorrompido
		}
		tipo := p[ini]
		celulas := int(binary.BigEndian.Uint16(p[ini+3:]))
		tamCab := 8
		if tipo == internoTabela {
			tamCab = 12
		} else if tipo != folhaTabela {
			return fmt.Errorf("página %d não é de tabela (tipo %d): %w", n, tipo, errCorrompido)
		}
		if ini+tamCab+2*celulas > len(p) {
			return errCorrompido
		}
		for i := 0; i < celulas; i++ {
			pos := int(binary.BigEndian.Uint16(p[ini+tamCab+2*i:]))
			if pos < ini+tamCab || pos >= b.util {
				return errCorrompido
			}
			if tipo == internoTabela {
				if pos+4 > len(p) {
					return errCorrompido
				}
				if err := descer(binary.BigEndian.Uint32(p[pos:]), nivel+1); err != nil {
					return err
				}
				continue
			}
			tam, k := varint(p[pos:])
			rowid, k2 := varint(p[pos+k:])
			if k == 0 || k2 == 0 || tam > maxRegistro {
				return errCorrompido
			}
			reg, err := b.carga(p, pos+k+k2, int(tam))
			if err != nil {
				return err
			}
			v, err := b.registro(reg)
			if err != nil {
				return err
			}
			if err := fn(int64(rowid), v); err != nil {
				return err
			}
		}
		if tipo == internoTabela {
			return descer(binary.BigEndian.Uint32(p[ini+8:]), nivel+1)
		}
		return nil
	}
	return descer(raiz, 0)
}

// carga junta a parte local do registro com as páginas de transbordo.
func (b *Banco) carga(p []byte, pos, tam int) ([]byte, error) {
	u := b.util
	x := u - 35
	local := tam
	if tam > x {
		m := ((u-12)*32)/255 - 23
		local = m + (tam-m)%(u-4)
		if local > x {
			local = m
		}
	}
	if pos+local > len(p) {
		return nil, errCorrompido
	}
	if local == tam {
		return p[pos : pos+tam], nil
	}
	if pos+local+4 > len(p) {
		return nil, errCorrompido
	}
	out := make([]byte, 0, tam)
	out = append(out, p[pos:pos+local]...)
	prox := binary.BigEndian.Uint32(p[pos+local:])
	for passos := 0; len(out) < tam; passos++ {
		if prox == 0 || passos > tam/(u-4)+1 {
			return nil, errCorrompido
		}
		o, err := b.lerPagina(prox)
		if err != nil {
			return nil, err
		}
		n := tam - len(out)
		if n > u-4 {
			n = u - 4
		}
		out = append(out, o[4:4+n]...)
		prox = binary.BigEndian.Uint32(o)
	}
	return out, nil
}

// registro decodifica o formato de registro do SQLite.
func (b *Banco) registro(r []byte) ([]any, error) {
	tamCab, k := varint(r)
	if k == 0 || tamCab > uint64(len(r)) || int(tamCab) < k {
		return nil, errCorrompido
	}
	cab := r[k:tamCab]
	corpo := r[tamCab:]
	var out []any
	for len(cab) > 0 {
		t, k := varint(cab)
		if k == 0 {
			return nil, errCorrompido
		}
		cab = cab[k:]
		var n int
		switch {
		case t == 0, t == 8, t == 9:
			n = 0
		case t <= 4:
			n = int(t)
		case t == 5:
			n = 6
		case t == 6, t == 7:
			n = 8
		case t == 10, t == 11:
			return nil, errCorrompido
		default:
			n = int((t - 12) / 2)
		}
		if n > len(corpo) {
			return nil, errCorrompido
		}
		d := corpo[:n]
		corpo = corpo[n:]
		switch {
		case t == 0:
			out = append(out, nil)
		case t == 8:
			out = append(out, int64(0))
		case t == 9:
			out = append(out, int64(1))
		case t <= 6:
			var v int64
			if d[0]&0x80 != 0 {
				v = -1
			}
			for _, c := range d {
				v = v<<8 | int64(c)
			}
			out = append(out, v)
		case t == 7:
			out = append(out, math.Float64frombits(binary.BigEndian.Uint64(d)))
		case t%2 == 0:
			out = append(out, append([]byte(nil), d...))
		default:
			out = append(out, b.texto(d))
		}
	}
	return out, nil
}

func (b *Banco) texto(d []byte) string {
	if b.utf16 == 0 {
		return string(d)
	}
	u := make([]uint16, len(d)/2)
	for i := range u {
		if b.utf16 == 2 {
			u[i] = binary.LittleEndian.Uint16(d[2*i:])
		} else {
			u[i] = binary.BigEndian.Uint16(d[2*i:])
		}
	}
	return string(utf16.Decode(u))
}

// varint lê um inteiro de tamanho variável do SQLite (até 9 bytes).
func varint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < 9 && i < len(b); i++ {
		if i == 8 {
			return v<<8 | uint64(b[i]), 9
		}
		v = v<<7 | uint64(b[i]&0x7F)
		if b[i]&0x80 == 0 {
			return v, i + 1
		}
	}
	return 0, 0
}

// colunas extrai os nomes das colunas de um CREATE TABLE.
func colunas(sql string) []Coluna {
	i := strings.IndexByte(sql, '(')
	j := strings.LastIndexByte(sql, ')')
	if i < 0 || j <= i {
		return nil
	}
	var partes []string
	nivel, ini := 0, i+1
	var aspas byte
	for k := i + 1; k < j; k++ {
		c := sql[k]
		switch {
		case aspas != 0:
			if c == aspas {
				aspas = 0
			}
		case c == '\'' || c == '"' || c == '`':
			aspas = c
		case c == '[':
			aspas = ']'
		case c == '(':
			nivel++
		case c == ')':
			nivel--
		case c == ',' && nivel == 0:
			partes = append(partes, sql[ini:k])
			ini = k + 1
		}
	}
	partes = append(partes, sql[ini:j])
	var out []Coluna
	for _, p := range partes {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		var nome string
		switch p[0] {
		case '"', '`', '\'':
			if f := strings.IndexByte(p[1:], p[0]); f >= 0 {
				nome = p[1 : 1+f]
			}
		case '[':
			if f := strings.IndexByte(p, ']'); f >= 0 {
				nome = p[1:f]
			}
		default:
			nome = strings.FieldsFunc(p, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '(' })[0]
		}
		switch strings.ToUpper(nome) {
		case "CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN":
			if p[0] != '"' && p[0] != '[' && p[0] != '`' {
				continue
			}
		}
		resto := strings.ToUpper(strings.Join(strings.Fields(p), " "))
		c := Coluna{Nome: nome, ChaveRowid: strings.Contains(resto, " INTEGER PRIMARY KEY") && !strings.Contains(resto, "PRIMARY KEY DESC")}
		// Afinidade pelo tipo declarado (regras da documentação do SQLite).
		tipo := resto
		if k := strings.Index(tipo, strings.ToUpper(nome)); k >= 0 {
			tipo = tipo[k+len(nome):]
		}
		for _, corte := range []string{" DEFAULT", " NOT ", " NULL", " PRIMARY", " UNIQUE", " CHECK", " REFERENCES", " COLLATE", " CONSTRAINT", " GENERATED"} {
			if k := strings.Index(tipo, corte); k >= 0 {
				tipo = tipo[:k]
			}
		}
		tem := func(ss ...string) bool {
			for _, x := range ss {
				if strings.Contains(tipo, x) {
					return true
				}
			}
			return false
		}
		c.Real = !tem("INT", "CHAR", "CLOB", "TEXT", "BLOB") && tem("REAL", "FLOA", "DOUB")
		c.Padrao = padrao(p)
		out = append(out, c)
	}
	return out
}

// padrao extrai o valor de DEFAULT de uma definição de coluna: texto entre
// aspas simples ou número. Expressões e NULL viram nil.
func padrao(def string) any {
	k := strings.Index(strings.ToUpper(def), " DEFAULT ")
	if k < 0 {
		return nil
	}
	v := strings.TrimSpace(def[k+9:])
	if v == "" {
		return nil
	}
	if v[0] == '\'' {
		var b strings.Builder
		for i := 1; i < len(v); i++ {
			if v[i] == '\'' {
				if i+1 < len(v) && v[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					continue
				}
				return b.String()
			}
			b.WriteByte(v[i])
		}
		return nil
	}
	tok := strings.Fields(v)[0]
	if n, err := strconv.ParseInt(tok, 10, 64); err == nil {
		return n
	}
	if f, err := strconv.ParseFloat(tok, 64); err == nil {
		return f
	}
	return nil
}
