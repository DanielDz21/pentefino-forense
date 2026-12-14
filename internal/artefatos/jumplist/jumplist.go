// Package jumplist lê as Jump Lists do Windows: as listas de "recentes" e
// "fixados" que cada aplicativo mostra na barra de tarefas. As automáticas
// (*.automaticDestinations-ms) são um contêiner OLE com um atalho por item e
// o stream DestList, que guarda caminho, máquina, número de aberturas e a
// data do último uso. As personalizadas (*.customDestinations-ms) são uma
// sequência de atalhos gravada pelo próprio aplicativo.
package jumplist

import (
	"encoding/binary"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/lnk"
)

// Item é uma entrada do DestList de uma Jump List automática.
type Item struct {
	Numero      uint32      `json:"numero"`      // também é o nome (em hexadecimal) do stream com o atalho
	Posicao     int         `json:"posicao_mru"` // 0 = usado mais recentemente
	Caminho     string      `json:"caminho"`
	Maquina     string      `json:"maquina,omitempty"`
	MAC         string      `json:"mac,omitempty"`
	Criacao     time.Time   `json:"criacao_droid_utc"`
	UltimoUso   time.Time   `json:"ultimo_uso_utc"`
	Aberturas   uint32      `json:"aberturas,omitempty"` // só no Windows 10 e 11
	Fixado      bool        `json:"fixado"`
	Atalho      *lnk.Atalho `json:"atalho,omitempty"`
	ErroAtalho  string      `json:"erro_atalho,omitempty"`
	DroidVolume string      `json:"droid_volume,omitempty"`
}

// Automatica é uma Jump List automática interpretada.
type Automatica struct {
	Versao    uint32 `json:"versao_destlist"` // 1 = Windows 7/8; 3 e 4 = Windows 10/11
	Itens     []Item `json:"itens"`
	Fixados   int    `json:"fixados"`
	Diretorio int    `json:"entradas_diretorio"` // entradas do contêiner, incluindo a raiz e o DestList
}

// LerAutomatica interpreta um arquivo *.automaticDestinations-ms.
func LerAutomatica(b []byte) (*Automatica, error) {
	fluxos, entradas, err := lerCFB(b)
	if err != nil {
		return nil, err
	}
	a := &Automatica{Diretorio: entradas}
	atalhos := map[string][]byte{}
	var dest []byte
	temDest := false
	for _, f := range fluxos {
		if f.nome == "DestList" {
			dest, temDest = f.dados, true
		} else {
			atalhos[strings.ToLower(f.nome)] = f.dados
		}
	}
	if !temDest {
		return nil, errors.New("Jump List sem o stream DestList")
	}
	if len(dest) < 32 {
		return a, nil // lista vazia
	}
	le := binary.LittleEndian
	a.Versao = le.Uint32(dest)
	total := le.Uint32(dest[4:])
	fixo := 114
	if a.Versao >= 2 {
		fixo = 130
	}
	pos := 32
	for i := 0; uint32(i) < total && pos+fixo <= len(dest); i++ {
		e := dest[pos:]
		tamCaminho := int(le.Uint16(e[fixo-2:]))
		if pos+fixo+2*tamCaminho > len(dest) {
			break
		}
		it := Item{Posicao: i, Numero: le.Uint32(e[88:]), UltimoUso: filetime(le.Uint64(e[100:])),
			Fixado: int32(le.Uint32(e[108:])) != -1, DroidVolume: lnk.GUID(e[8:24])}
		it.Maquina = cstr(e[72:88])
		it.MAC, it.Criacao = lnk.MACeHorario(e[24:40])
		if a.Versao >= 2 {
			it.Aberturas = le.Uint32(e[116:])
		}
		u := make([]uint16, tamCaminho)
		for j := range u {
			u[j] = le.Uint16(e[fixo+2*j:])
		}
		it.Caminho = string(utf16.Decode(u))
		if d, ok := atalhos[strconv.FormatUint(uint64(it.Numero), 16)]; ok {
			if at, err := lnk.Ler(d); err == nil {
				it.Atalho = at
			} else {
				it.ErroAtalho = err.Error()
			}
		}
		if it.Fixado {
			a.Fixados++
		}
		a.Itens = append(a.Itens, it)
		pos += fixo + 2*tamCaminho
		if a.Versao >= 2 {
			pos += 4
		}
	}
	return a, nil
}

// LerPersonalizada devolve os atalhos de um arquivo *.customDestinations-ms,
// localizados pela assinatura de atalho, na ordem em que aparecem.
func LerPersonalizada(b []byte) ([]*lnk.Atalho, error) {
	if len(b) < 24 {
		return nil, errors.New("Jump List personalizada curta demais")
	}
	var out []*lnk.Atalho
	for _, p := range lnk.Procurar(b) {
		if a, err := lnk.Ler(b[p:]); err == nil {
			out = append(out, a)
		}
	}
	return out, nil
}

// aplicativos conhecidos, pelo AppID que dá nome ao arquivo da Jump List.
var aplicativos = map[string]string{
	"f01b4d95cf55d32a": "Explorador de Arquivos",
	"1b4dd67f29cb1962": "Explorador de Arquivos (Windows 7)",
	"5f7b5f1e01b83767": "Acesso rápido do Explorador",
	"7e4dca80246863e3": "Painel de Controle",
	"9b9cdc69c1c24e2b": "Bloco de Notas",
	"918e0ecb43d17e23": "Bloco de Notas (32 bits)",
	"12dc1ea8e34b5a6":  "Paint",
	"1bc392b8e104a00e": "Conexão de Área de Trabalho Remota",
	"28c8b86deab549a1": "Internet Explorer",
	"9d1f905ce5044aee": "Microsoft Edge (legado)",
	"ccba5a5986c77e43": "Microsoft Edge",
	"5d696d521de238c3": "Google Chrome",
	"590aee7bdd69b59b": "Windows PowerShell",
	"a7bd71699cd38d1c": "Microsoft Word 2010",
	"9839aec31243a928": "Microsoft Excel 2010",
	"9c7cc110ff56d1bd": "Microsoft PowerPoint 2010",
	"de48a32edcbe79e4": "Adobe Acrobat Reader",
	"290532160612e071": "WinRAR",
	"74d7f43c1561fc1e": "Windows Media Player",
}

// Aplicativo devolve o nome do aplicativo dono da Jump List a partir do nome
// do arquivo (AppID.automaticDestinations-ms). Vazio se não for conhecido.
func Aplicativo(arquivo string) string {
	return aplicativos[AppID(arquivo)]
}

// AppID devolve o identificador do aplicativo a partir do nome do arquivo.
func AppID(arquivo string) string {
	if i := strings.LastIndexAny(arquivo, `/\`); i >= 0 {
		arquivo = arquivo[i+1:]
	}
	if i := strings.IndexByte(arquivo, '.'); i >= 0 {
		arquivo = arquivo[:i]
	}
	return strings.ToLower(arquivo)
}

func filetime(v uint64) time.Time {
	const epoca = 116444736000000000
	if v < epoca || v > 1<<62 {
		return time.Time{}
	}
	v -= epoca
	return time.Unix(int64(v/10000000), int64(v%10000000)*100).UTC()
}

func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			b = b[:i]
			break
		}
	}
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}
