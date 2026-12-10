// Package utmp lê os registros binários de sessão do Linux: wtmp (histórico
// de logins, logouts e reinicializações), btmp (tentativas de login com
// falha) e utmp (sessões abertas). Formato da glibc em x86_64 e arm64, com
// registros de 384 bytes.
package utmp

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"time"
)

// Tipos de registro (ut_type).
const (
	Vazio        = 0
	NivelExec    = 1
	Boot         = 2
	RelogioNovo  = 3
	RelogioVelho = 4
	Init         = 5
	Login        = 6
	Sessao       = 7
	Encerrada    = 8
)

const tamRegistro = 384

var nomesTipo = map[int16]string{Vazio: "vazio", NivelExec: "nível de execução", Boot: "inicialização do sistema", RelogioNovo: "relógio ajustado (novo)",
	RelogioVelho: "relógio ajustado (antigo)", Init: "processo do init", Login: "aguardando login", Sessao: "sessão de usuário", Encerrada: "sessão encerrada"}

// Registro é uma entrada de wtmp, btmp ou utmp.
type Registro struct {
	Tipo     int16     `json:"tipo"`
	TipoNome string    `json:"tipo_nome"`
	PID      int32     `json:"pid"`
	Terminal string    `json:"terminal"`
	ID       string    `json:"id,omitempty"`
	Usuario  string    `json:"usuario"`
	Origem   string    `json:"origem,omitempty"`   // nome do host remoto ou versão do kernel
	Endereco string    `json:"endereco,omitempty"` // IP remoto, quando gravado
	Horario  time.Time `json:"horario_utc"`
	Sessao   int32     `json:"sessao,omitempty"`
}

// Ler percorre o arquivo e chama fn para cada registro não vazio. Um resto
// menor que um registro no fim do arquivo é ignorado.
func Ler(r io.Reader, fn func(Registro) error) (int, error) {
	br := bufio.NewReaderSize(r, 64*tamRegistro)
	b := make([]byte, tamRegistro)
	n := 0
	for {
		if _, err := io.ReadFull(br, b); err != nil {
			return n, nil
		}
		le := binary.LittleEndian
		x := Registro{Tipo: int16(le.Uint16(b)), PID: int32(le.Uint32(b[4:])), Terminal: cstr(b[8:40]), ID: cstr(b[40:44]),
			Usuario: cstr(b[44:76]), Origem: cstr(b[76:332]), Sessao: int32(le.Uint32(b[336:]))}
		if x.Tipo == Vazio && x.Usuario == "" && x.Terminal == "" {
			continue
		}
		x.TipoNome = nomesTipo[x.Tipo]
		if s := int64(int32(le.Uint32(b[340:]))); s > 0 {
			x.Horario = time.Unix(s, int64(le.Uint32(b[344:]))*1000).UTC()
		}
		end := b[348:364]
		switch {
		case bytes.Equal(end, make([]byte, 16)):
		case bytes.Equal(end[4:], make([]byte, 12)):
			x.Endereco = net.IP(end[:4]).String()
		default:
			x.Endereco = net.IP(end).String()
		}
		n++
		if err := fn(x); err != nil {
			return n, err
		}
	}
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(bytes.ToValidUTF8(b, []byte("?")))
}
