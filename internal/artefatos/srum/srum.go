// Package srum lê o banco do monitor de uso de recursos do Windows (SRUM,
// arquivo SRUDB.dat): quanto cada programa enviou e recebeu pela rede e
// quanto leu e gravou em disco, por usuário, em amostras de cerca de uma hora
// guardadas por 30 a 60 dias.
package srum

import (
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/ese"
)

// Tabelas do SRUM (o nome é o GUID do provedor).
const (
	TabelaRede       = "{973F5D5C-1D90-4944-BE8E-24B94231A174}" // uso de rede por programa
	TabelaAplicativo = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}" // uso de processador e disco por programa
	tabelaIDs        = "SruDbIdMapTable"
	maxRegistros     = 2000000
)

// UsoRede é uma amostra da tabela de uso de rede.
type UsoRede struct {
	ID            int64     `json:"id"`
	Horario       time.Time `json:"horario_utc"`
	Programa      string    `json:"programa"`
	TipoPrograma  string    `json:"tipo_programa,omitempty"` // "programa", "serviço" ou "pacote"
	Usuario       string    `json:"usuario_sid"`
	Interface     uint64    `json:"interface_luid"`
	TipoInterface string    `json:"tipo_interface,omitempty"`
	Enviados      int64     `json:"bytes_enviados"`
	Recebidos     int64     `json:"bytes_recebidos"`
}

// UsoAplicativo é uma amostra da tabela de uso de recursos por programa.
type UsoAplicativo struct {
	ID              int64     `json:"id"`
	Horario         time.Time `json:"horario_utc"`
	Programa        string    `json:"programa"`
	TipoPrograma    string    `json:"tipo_programa,omitempty"`
	Usuario         string    `json:"usuario_sid"`
	LidosFrente     int64     `json:"bytes_lidos_primeiro_plano"`
	GravadosFrente  int64     `json:"bytes_gravados_primeiro_plano"`
	LidosFundo      int64     `json:"bytes_lidos_segundo_plano"`
	GravadosFundo   int64     `json:"bytes_gravados_segundo_plano"`
	TempoEmPrimeiro int64     `json:"tempo_em_primeiro_plano_ms"`
}

// Dados é o conteúdo lido de um SRUDB.dat.
type Dados struct {
	Rede        []UsoRede
	Aplicativos []UsoAplicativo
	// Sujo: o banco não foi fechado de forma limpa; as amostras mais recentes
	// podem estar só nos logs de transação, que este leitor não aplica.
	Sujo bool
	// Identificadores lidos da tabela que traduz números em programas e usuários.
	Identificadores int
}

type identificador struct {
	tipo  int64
	valor string
}

// Ler interpreta um SRUDB.dat.
func Ler(r io.ReaderAt, tam int64) (*Dados, error) {
	b, err := ese.Abrir(r, tam)
	if err != nil {
		return nil, err
	}
	d := &Dados{Sujo: b.Sujo}
	ids := map[int64]identificador{}
	if t, ok := b.Tabela(tabelaIDs); ok {
		err = t.Percorrer(func(x ese.Registro) error {
			tipo, _ := x.Inteiro("IdType")
			i, ok := x.Inteiro("IdIndex")
			if !ok || len(ids) >= maxRegistros {
				return nil
			}
			blob, _ := x.Bytes("IdBlob")
			v := ""
			if tipo == 3 {
				v = SID(blob)
			} else {
				v = ese.TextoDe(blob)
			}
			ids[i] = identificador{tipo, v}
			return nil
		})
		d.Identificadores = len(ids)
		if err != nil {
			return d, err
		}
	} else {
		return d, fmt.Errorf("SRUM: tabela %s ausente (o arquivo é um banco ESE, mas não é um SRUDB.dat)", tabelaIDs)
	}
	programa := func(x ese.Registro) (string, string) {
		n, _ := x.Inteiro("AppId")
		i, ok := ids[n]
		if !ok || i.valor == "" {
			return fmt.Sprintf("(sem nome no SRUM, identificador %d)", n), ""
		}
		return i.valor, [...]string{"programa", "serviço", "pacote", ""}[min(max(i.tipo, 0), 3)]
	}
	usuario := func(x ese.Registro) string {
		n, _ := x.Inteiro("UserId")
		return ids[n].valor
	}
	if t, ok := b.Tabela(TabelaRede); ok {
		err = t.Percorrer(func(x ese.Registro) error {
			if len(d.Rede) >= maxRegistros {
				return nil
			}
			u := UsoRede{Usuario: usuario(x)}
			u.ID, _ = x.Inteiro("AutoIncId")
			u.Horario, _ = x.Data("TimeStamp")
			u.Programa, u.TipoPrograma = programa(x)
			luid, _ := x.Inteiro("InterfaceLuid")
			u.Interface, u.TipoInterface = uint64(luid), TipoInterface(uint64(luid))
			u.Enviados, _ = x.Inteiro("BytesSent")
			u.Recebidos, _ = x.Inteiro("BytesRecvd")
			d.Rede = append(d.Rede, u)
			return nil
		})
		if err != nil {
			return d, err
		}
	}
	if t, ok := b.Tabela(TabelaAplicativo); ok {
		err = t.Percorrer(func(x ese.Registro) error {
			if len(d.Aplicativos) >= maxRegistros {
				return nil
			}
			u := UsoAplicativo{Usuario: usuario(x)}
			u.ID, _ = x.Inteiro("AutoIncId")
			u.Horario, _ = x.Data("TimeStamp")
			u.Programa, u.TipoPrograma = programa(x)
			u.LidosFrente, _ = x.Inteiro("ForegroundBytesRead")
			u.GravadosFrente, _ = x.Inteiro("ForegroundBytesWritten")
			u.LidosFundo, _ = x.Inteiro("BackgroundBytesRead")
			u.GravadosFundo, _ = x.Inteiro("BackgroundBytesWritten")
			u.TempoEmPrimeiro, _ = x.Inteiro("FaceTime")
			u.TempoEmPrimeiro /= 10000 // de unidades de 100 ns para ms
			d.Aplicativos = append(d.Aplicativos, u)
			return nil
		})
	}
	return d, err
}

// SID converte um identificador de segurança binário no texto S-1-...
func SID(b []byte) string {
	if len(b) < 8 || b[0] != 1 || int(b[1]) > 15 || len(b) < 8+4*int(b[1]) {
		return ""
	}
	var aut uint64
	for _, x := range b[2:8] {
		aut = aut<<8 | uint64(x)
	}
	var s strings.Builder
	fmt.Fprintf(&s, "S-1-%d", aut)
	for i := 0; i < int(b[1]); i++ {
		fmt.Fprintf(&s, "-%d", binary.LittleEndian.Uint32(b[8+4*i:]))
	}
	return s.String()
}

// TipoInterface traduz o tipo guardado no LUID da interface de rede (IfType
// do IANA, nos 16 bits mais altos).
func TipoInterface(luid uint64) string {
	switch luid >> 48 {
	case 6:
		return "cabo (Ethernet)"
	case 71:
		return "Wi-Fi"
	case 243, 244:
		return "rede móvel"
	case 23:
		return "PPP"
	case 24:
		return "loopback"
	case 131:
		return "túnel (VPN)"
	case 0:
		return ""
	}
	return fmt.Sprintf("tipo %d", luid>>48)
}
