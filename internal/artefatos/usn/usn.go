// Package usn lê o diário de alterações do NTFS ($UsnJrnl:$J): cada registro
// diz que um arquivo foi criado, alterado, renomeado ou apagado, e quando.
// Entende os registros USN_RECORD_V2 e V3; os V4 (faixas alteradas, sem nome)
// são contados e ignorados.
package usn

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"time"
	"unicode/utf16"
)

// Motivos (campo Reason) de um registro USN.
const (
	DadosSobrescritos   = 0x00000001
	DadosEstendidos     = 0x00000002
	DadosTruncados      = 0x00000004
	StreamSobrescrito   = 0x00000010
	StreamEstendido     = 0x00000020
	StreamTruncado      = 0x00000040
	Criacao             = 0x00000100
	Exclusao            = 0x00000200
	AtributosEstendidos = 0x00000400
	Seguranca           = 0x00000800
	NomeAntigo          = 0x00001000
	NomeNovo            = 0x00002000
	Indexacao           = 0x00004000
	InfoBasica          = 0x00008000
	LinkFisico          = 0x00010000
	Compressao          = 0x00020000
	Criptografia        = 0x00040000
	IDObjeto            = 0x00080000
	PontoReanalise      = 0x00100000
	Stream              = 0x00200000
	Transacao           = 0x00400000
	Integridade         = 0x00800000
	Fechamento          = 0x80000000
)

var nomesMotivo = []struct {
	bit  uint32
	nome string
}{
	{Criacao, "criação"}, {Exclusao, "exclusão"}, {NomeAntigo, "renomeação (nome antigo)"}, {NomeNovo, "renomeação (nome novo)"},
	{DadosSobrescritos, "dados sobrescritos"}, {DadosEstendidos, "dados acrescentados"}, {DadosTruncados, "dados truncados"},
	{StreamSobrescrito, "stream sobrescrito"}, {StreamEstendido, "stream acrescentado"}, {StreamTruncado, "stream truncado"},
	{Stream, "stream criado ou removido"}, {InfoBasica, "atributos ou datas alterados"}, {Seguranca, "permissões alteradas"},
	{AtributosEstendidos, "atributos estendidos"}, {LinkFisico, "link físico"}, {Compressao, "compressão"},
	{Criptografia, "criptografia"}, {IDObjeto, "id de objeto"}, {PontoReanalise, "ponto de reanálise"},
	{Indexacao, "indexação"}, {Transacao, "transação"}, {Integridade, "integridade"}, {Fechamento, "fechamento"},
}

// Atributos de arquivo usados na interpretação.
const AtributoDiretorio = 0x10

// Registro é uma entrada do diário.
type Registro struct {
	USN       int64     `json:"usn"`
	Horario   time.Time `json:"horario_utc"`
	Entrada   uint64    `json:"entrada_mft"`     // número do registro na $MFT
	Sequencia uint16    `json:"sequencia"`       // número de sequência do registro
	Pai       uint64    `json:"entrada_mft_pai"` // registro do diretório que contém o arquivo
	SeqPai    uint16    `json:"sequencia_pai"`
	Nome      string    `json:"nome"`
	Motivo    uint32    `json:"motivo"`
	Origem    uint32    `json:"origem,omitempty"`
	Atributos uint32    `json:"atributos"`
	Versao    uint16    `json:"versao"`
}

// Diretorio informa se o registro é de um diretório.
func (r Registro) Diretorio() bool { return r.Atributos&AtributoDiretorio != 0 }

// Motivos devolve os motivos do registro por extenso.
func (r Registro) Motivos() string {
	var p []string
	for _, m := range nomesMotivo {
		if r.Motivo&m.bit != 0 {
			p = append(p, m.nome)
		}
	}
	return strings.Join(p, ", ")
}

// Estatistica resume a leitura.
type Estatistica struct {
	Registros int   // registros V2 e V3 entregues
	V4        int   // registros V4 ignorados
	Invalidos int   // posições que pareciam registro e não eram
	Bytes     int64 // bytes percorridos
}

const (
	tamMinimo = 60
	tamMaximo = 0x1000 // nome de 255 caracteres cabe com folga
)

// Ler percorre o diário e chama fn para cada registro. O trecho esparso
// (zeros) do início e os preenchimentos entre páginas são pulados. Erro de fn
// interrompe a leitura.
func Ler(r io.Reader, fn func(Registro) error) (Estatistica, error) {
	var st Estatistica
	br := bufio.NewReaderSize(r, 1<<20)
	cab := make([]byte, 8)
	buf := make([]byte, tamMaximo)
	for {
		if _, err := io.ReadFull(br, cab); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return st, nil
			}
			return st, err
		}
		st.Bytes += 8
		tam := binary.LittleEndian.Uint32(cab)
		if tam == 0 {
			continue
		}
		maior, menor := binary.LittleEndian.Uint16(cab[4:]), binary.LittleEndian.Uint16(cab[6:])
		if tam < tamMinimo || tam > tamMaximo || tam%8 != 0 || maior < 2 || maior > 4 || menor != 0 {
			st.Invalidos++
			continue
		}
		copy(buf, cab)
		n, err := io.ReadFull(br, buf[8:tam])
		st.Bytes += int64(n)
		if err != nil {
			return st, nil // diário cortado no meio do último registro
		}
		if maior == 4 {
			st.V4++
			continue
		}
		reg, ok := interpretar(buf[:tam], maior)
		if !ok {
			st.Invalidos++
			continue
		}
		st.Registros++
		if err := fn(reg); err != nil {
			return st, err
		}
	}
}

func interpretar(b []byte, versao uint16) (Registro, bool) {
	le := binary.LittleEndian
	r := Registro{Versao: versao}
	var resto []byte
	if versao == 2 {
		ref, pai := le.Uint64(b[8:]), le.Uint64(b[16:])
		r.Entrada, r.Sequencia = ref&0xFFFFFFFFFFFF, uint16(ref>>48)
		r.Pai, r.SeqPai = pai&0xFFFFFFFFFFFF, uint16(pai>>48)
		resto = b[24:]
	} else {
		if len(b) < 76 {
			return r, false
		}
		// Identificadores de 128 bits: no NTFS só os 64 bits baixos são usados.
		ref, pai := le.Uint64(b[8:]), le.Uint64(b[24:])
		r.Entrada, r.Sequencia = ref&0xFFFFFFFFFFFF, uint16(ref>>48)
		r.Pai, r.SeqPai = pai&0xFFFFFFFFFFFF, uint16(pai>>48)
		resto = b[40:]
	}
	if len(resto) < 36 {
		return r, false
	}
	r.USN = int64(le.Uint64(resto))
	r.Horario = filetime(le.Uint64(resto[8:]))
	r.Motivo, r.Origem = le.Uint32(resto[16:]), le.Uint32(resto[20:])
	r.Atributos = le.Uint32(resto[28:])
	tamNome, posNome := int(le.Uint16(resto[32:])), int(le.Uint16(resto[34:]))
	if tamNome%2 != 0 || posNome < tamMinimo || posNome+tamNome > len(b) {
		return r, false
	}
	u := make([]uint16, tamNome/2)
	for i := range u {
		u[i] = le.Uint16(b[posNome+2*i:])
	}
	r.Nome = string(utf16.Decode(u))
	return r, true
}

// filetime converte FILETIME (intervalos de 100 ns desde 1601) em horário UTC.
func filetime(v uint64) time.Time {
	const epoca = 116444736000000000
	if v < epoca || v > 1<<62 {
		return time.Time{}
	}
	v -= epoca
	return time.Unix(int64(v/10000000), int64(v%10000000)*100).UTC()
}
