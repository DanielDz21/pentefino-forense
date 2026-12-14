package analysis

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// registroMFT monta um registro FILE de 1024 bytes com $STANDARD_INFORMATION
// e $FILE_NAME, com a marca de fixup aplicada como no disco. si e fn são as
// criações de cada atributo.
func registroMFT(dir bool, pai uint64, nome string, si, fn time.Time) []byte {
	le := binary.LittleEndian
	ft := func(t time.Time) uint64 { return uint64(t.UnixNano()/100) + 116444736000000000 }
	r := make([]byte, 1024)
	copy(r, "FILE")
	le.PutUint16(r[4:], 0x30)
	le.PutUint16(r[6:], 3)
	le.PutUint16(r[0x10:], 1)
	le.PutUint16(r[0x14:], 0x38)
	flags := uint16(1)
	if dir {
		flags |= 2
	}
	le.PutUint16(r[0x16:], flags)
	le.PutUint32(r[0x1C:], 1024)
	off := 0x38
	atributo := func(tipo uint32, valor []byte) {
		t := (0x18 + len(valor) + 7) &^ 7
		le.PutUint32(r[off:], tipo)
		le.PutUint32(r[off+4:], uint32(t))
		le.PutUint32(r[off+0x10:], uint32(len(valor)))
		le.PutUint16(r[off+0x14:], 0x18)
		copy(r[off+0x18:], valor)
		off += t
	}
	a := make([]byte, 48)
	for i := 0; i < 4; i++ {
		le.PutUint64(a[8*i:], ft(si))
	}
	atributo(0x10, a)
	u := utf16.Encode([]rune(nome))
	b := make([]byte, 66+2*len(u))
	le.PutUint64(b, pai|1<<48)
	le.PutUint64(b[8:], ft(fn))
	le.PutUint64(b[16:], ft(fn))
	b[64], b[65] = byte(len(u)), 1
	for i, c := range u {
		le.PutUint16(b[66+2*i:], c)
	}
	atributo(0x30, b)
	le.PutUint32(r[off:], 0xFFFFFFFF)
	le.PutUint16(r[0x30:], 0xBEEF)
	for i := 1; i <= 2; i++ {
		copy(r[0x30+2*i:], r[i*512-2:i*512])
		le.PutUint16(r[i*512-2:], 0xBEEF)
	}
	return r
}

func TestDatasAdulteradas(t *testing.T) {
	antiga := time.Date(2019, 3, 1, 10, 0, 0, 0, time.UTC)             // segundo exato
	antigaReal := time.Date(2019, 3, 1, 10, 0, 0, 987654300, time.UTC) // com fração, como o sistema grava
	real := time.Date(2027, 1, 10, 12, 0, 0, 123456700, time.UTC)
	// Os registros 0 a 9 só ocupam posição; a raiz é o 5.
	var img bytes.Buffer
	reg := func(n int, b []byte) {
		for img.Len() < n*1024 {
			img.Write(registroMFT(false, 5, "$reservado", real, real))
		}
		img.Write(b)
	}
	reg(10, registroMFT(true, 5, "Users", real, real))
	reg(11, registroMFT(true, 10, "Public", real, real))
	reg(12, registroMFT(true, 5, "Program Files", real, real))
	reg(13, registroMFT(true, 12, "Aplicativo", real, real))
	reg(14, registroMFT(false, 11, "svchost.exe", antiga, real))             // os dois sinais: achado
	reg(15, registroMFT(false, 11, "copiado.exe", antigaReal, real))         // data antiga com fração: cópia que preserva datas
	reg(16, registroMFT(false, 11, "normal.exe", real, real))                // datas iguais
	reg(17, registroMFT(false, 13, "biblioteca.dll", antiga, real))          // pasta de instalador
	reg(18, registroMFT(false, 11, "planilha.xlsx", antiga, real))           // não é programa
	reg(19, registroMFT(false, 11, "futuro.exe", real.Add(time.Hour), real)) // mostrada depois da real

	col := coletaFalsaSO(t, "windows", "datas", map[string]string{
		"ntfs/MFT":                         img.String(),
		"arquivos/C/$Extend/$UsnJrnl%3A$J": string(make([]byte, 4096)),
	})
	r, err := Analisar(col, Opcoes{SemSigma: true}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	var as []Achado
	for _, a := range r.Achados {
		if a.Regra == "win.evasao.datas_adulteradas" {
			as = append(as, a)
		}
	}
	if len(as) != 1 {
		t.Fatalf("esperava 1 achado de datas adulteradas, vieram %d: %+v", len(as), as)
	}
	a := as[0]
	if a.Severidade != Media || a.Tecnica != "T1070.006" || a.TecnicaNome == "" || !strings.HasSuffix(a.Titulo, "svchost.exe") {
		t.Errorf("achado inesperado: %+v", a)
	}
	if a.Horario == nil || !a.Horario.Equal(real) {
		t.Errorf("o achado deve entrar na linha do tempo pela data real: %v", a.Horario)
	}
	if len(a.Arquivos) != 1 || a.Arquivos[0] != `C:\Users\Public\svchost.exe` {
		t.Errorf("arquivo suspeito: %v", a.Arquivos)
	}
	ev := a.Evidencias[0].Trecho
	for _, trecho := range []string{`C:\Users\Public\svchost.exe`, "2019-03-01 10:00:00.000Z", "2027-01-10 12:00:00.123Z", "registro 14-1"} {
		if !strings.Contains(ev, trecho) {
			t.Errorf("evidência sem %q: %s", trecho, ev)
		}
	}
	if !strings.Contains(a.Explicacao, "7 anos anterior") {
		t.Errorf("explicação: %s", a.Explicacao)
	}
}

func TestDuracaoPorExtenso(t *testing.T) {
	for d, quer := range map[time.Duration]string{
		90 * time.Second: "1 minuto", 5 * time.Hour: "5 horas", 24 * time.Hour: "1 dia", 45 * 24 * time.Hour: "45 dias",
		90 * 24 * time.Hour: "3 meses", 400 * 24 * time.Hour: "1 ano", 3000 * 24 * time.Hour: "8 anos",
	} {
		if got := duracaoPorExtenso(d); got != quer {
			t.Errorf("%v: %q, esperado %q", d, got, quer)
		}
	}
}
