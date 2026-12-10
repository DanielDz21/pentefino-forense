package usn

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"os"
	"testing"
	"time"
)

func trecho(t testing.TB) []byte {
	t.Helper()
	f, err := os.Open("testdata/J_server2022_trecho.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Os números esperados foram obtidos com um leitor independente em Python
// (ver testdata/LEIAME.md).
func TestLerDiarioReal(t *testing.T) {
	var rs []Registro
	st, err := Ler(bytes.NewReader(trecho(t)), func(r Registro) error { rs = append(rs, r); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if st.Registros != 4063 || st.Invalidos != 0 || st.V4 != 0 {
		t.Fatalf("estatística inesperada: %+v", st)
	}
	var criados, apagados, renomeados int
	for _, r := range rs {
		if r.Motivo&(Criacao|Fechamento) == Criacao|Fechamento {
			criados++
		}
		if r.Motivo&(Exclusao|Fechamento) == Exclusao|Fechamento {
			apagados++
		}
		if r.Motivo&NomeNovo != 0 {
			renomeados++
		}
	}
	if criados != 424 || apagados != 39 || renomeados != 85 {
		t.Errorf("criados=%d apagados=%d renomeados=%d; esperado 424, 39 e 85", criados, apagados, renomeados)
	}
	confere := func(r Registro, usn int64, quando string, entrada uint64, seq uint16, pai uint64, nome string, motivo uint32) {
		t.Helper()
		q, _ := time.Parse(time.RFC3339Nano, quando)
		if r.USN != usn || !r.Horario.Equal(q) || r.Entrada != entrada || r.Sequencia != seq || r.Pai != pai || r.Nome != nome || r.Motivo != motivo {
			t.Errorf("registro inesperado: %+v", r)
		}
	}
	confere(rs[0], 0, "2023-10-18T05:43:38.2214953Z", 36068, 1, 11265, "imm32.dll", Fechamento)
	confere(rs[1000], 95960, "2023-10-18T05:43:43.8328026Z", 101243, 1, 4432, "data.dat.tmp", Fechamento|Criacao|DadosEstendidos)
	confere(rs[len(rs)-1], 393056, "2023-10-18T05:43:51.270249Z", 101264, 1, 2018, "setupapi.dev.log", DadosEstendidos)
	if m := rs[1000].Motivos(); m != "criação, dados acrescentados, fechamento" {
		t.Errorf("motivos por extenso: %q", m)
	}
}

func TestRegistroAvulso(t *testing.T) {
	b, err := os.ReadFile("testdata/record.usn")
	if err != nil {
		t.Fatal(err)
	}
	var rs []Registro
	if _, err := Ler(bytes.NewReader(b), func(r Registro) error { rs = append(rs, r); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || rs[0].Nome != "BTDevManager.log" || rs[0].USN != 20342374400 || rs[0].Entrada != 115 || rs[0].Sequencia != 37224 ||
		rs[0].Pai != 141883 || rs[0].Horario.Format(time.RFC3339) != "2013-10-19T12:16:53Z" {
		t.Fatalf("registro inesperado: %+v", rs)
	}
}

// Registro V3 montado conforme a estrutura USN_RECORD_V3 da documentação da
// Microsoft (identificadores de 128 bits), precedido de zeros e seguido de um
// registro V4 e de lixo.
func TestV3ZerosELixo(t *testing.T) {
	nome := []byte{'a', 0, '.', 0, 't', 0, 'x', 0, 't', 0}
	v3 := make([]byte, 88)
	le := binary.LittleEndian
	le.PutUint32(v3, 88)
	le.PutUint16(v3[4:], 3)
	le.PutUint64(v3[8:], 7<<48|1234)
	le.PutUint64(v3[24:], 2<<48|5)
	le.PutUint64(v3[40:], 4096)
	le.PutUint64(v3[48:], 133420814182214953)
	le.PutUint32(v3[56:], Exclusao|Fechamento)
	le.PutUint32(v3[68:], AtributoDiretorio)
	le.PutUint16(v3[72:], uint16(len(nome)))
	le.PutUint16(v3[74:], 76)
	copy(v3[76:], nome)
	v4 := make([]byte, 80)
	le.PutUint32(v4, 80)
	le.PutUint16(v4[4:], 4)
	dados := append(make([]byte, 4096), v3...)
	dados = append(dados, v4...)
	dados = append(dados, 0xFF, 0xFF, 0xFF, 0xFF, 1, 2, 3, 4, 9, 9, 9)
	var rs []Registro
	st, err := Ler(bytes.NewReader(dados), func(r Registro) error { rs = append(rs, r); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if st.Registros != 1 || st.V4 != 1 || st.Invalidos != 1 {
		t.Fatalf("estatística inesperada: %+v", st)
	}
	r := rs[0]
	if r.Nome != "a.txt" || r.Entrada != 1234 || r.Sequencia != 7 || r.Pai != 5 || r.SeqPai != 2 || r.USN != 4096 || !r.Diretorio() || r.Versao != 3 {
		t.Fatalf("registro V3 inesperado: %+v", r)
	}
}

func FuzzLer(f *testing.F) {
	b := trecho(f)
	f.Add(b[:4096])
	f.Add(b[95960 : 95960+512])
	f.Add([]byte{88, 0, 0, 0, 3, 0, 0, 0})
	f.Fuzz(func(t *testing.T, dados []byte) {
		_, _ = Ler(bytes.NewReader(dados), func(r Registro) error {
			_ = r.Motivos()
			return nil
		})
	})
}
