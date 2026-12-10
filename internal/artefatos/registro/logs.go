package registro

import (
	"encoding/binary"
	"math/bits"
	"sort"
)

// entradaLog é uma entrada HvLE de um log de transação (formato do
// Windows 8.1 em diante).
type entradaLog struct {
	seq     uint32
	tamBins uint32
	paginas []struct{ off, tam uint32 }
	dados   []byte
}

// lerLog extrai as entradas HvLE válidas (hashes Marvin32 conferidos).
func lerLog(b []byte) []entradaLog {
	le := binary.LittleEndian
	if len(b) < 512 || string(b[:4]) != "regf" {
		return nil
	}
	var out []entradaLog
	esperada := le.Uint32(b[4:]) // a primeira entrada tem a sequência do cabeçalho do log
	for p := 512; p+40 <= len(b); {
		if string(b[p:p+4]) != "HvLE" {
			break
		}
		tam := int(le.Uint32(b[p+4:]))
		if tam < 40 || tam%512 != 0 || p+tam > len(b) {
			break
		}
		e := b[p : p+tam]
		if marvin32(e[40:]) != le.Uint64(e[24:]) || marvin32(e[:32]) != le.Uint64(e[32:]) {
			break // entrada incompleta ou de uma sessão anterior
		}
		n := int(le.Uint32(e[20:]))
		ent := entradaLog{seq: le.Uint32(e[12:]), tamBins: le.Uint32(e[16:])}
		if ent.seq != esperada {
			break
		}
		esperada++
		if 40+8*n > len(e) {
			break
		}
		total := 0
		for i := 0; i < n; i++ {
			pg := struct{ off, tam uint32 }{le.Uint32(e[40+8*i:]), le.Uint32(e[44+8*i:])}
			ent.paginas = append(ent.paginas, pg)
			total += int(pg.tam)
		}
		ini := 40 + 8*n
		if ini+total > len(e) {
			break
		}
		ent.dados = e[ini : ini+total]
		out = append(out, ent)
		p += tam
	}
	return out
}

// aplicarLogs aplica os logs elegíveis (sequência do log >= sequência
// secundária do hive), o de entradas mais antigas primeiro e o outro só se
// continuar a sequência, como descrito na especificação do formato regf de
// Maxim Suhanov (github.com/msuhanov/regf).
func (h *Hive) aplicarLogs(seq uint32, logs [][]byte) int {
	var lotes [][]entradaLog
	for _, l := range logs {
		if len(l) < 512 || binary.LittleEndian.Uint32(l[4:]) < seq {
			continue
		}
		if es := lerLog(l); len(es) > 0 {
			lotes = append(lotes, es)
		}
	}
	sort.Slice(lotes, func(i, j int) bool { return lotes[i][0].seq < lotes[j][0].seq })
	aplicadas := 0
	var ultima uint32
	for i, lote := range lotes {
		if i > 0 && lote[0].seq != ultima+1 {
			break
		}
		for _, e := range lote {
			if need := inicioBins + int(e.tamBins); need > len(h.b) && e.tamBins < 1<<31 {
				h.b = append(h.b, make([]byte, need-len(h.b))...)
			}
			d := e.dados
			for _, pg := range e.paginas {
				ini := inicioBins + int(pg.off)
				if ini+int(pg.tam) > len(h.b) || int(pg.tam) > len(d) {
					return aplicadas
				}
				copy(h.b[ini:], d[:pg.tam])
				d = d[pg.tam:]
			}
			aplicadas++
			ultima = e.seq
		}
	}
	return aplicadas
}

// marvin32 é o hash usado nas entradas de log do registro (semente fixa).
func marvin32(b []byte) uint64 {
	var semente uint64 = 0x82EF4D887A4E55C5
	s0, s1 := uint32(semente), uint32(semente>>32)
	bloco := func() {
		s1 ^= s0
		s0 = bits.RotateLeft32(s0, 20) + s1
		s1 = bits.RotateLeft32(s1, 9) ^ s0
		s0 = bits.RotateLeft32(s0, 27) + s1
		s1 = bits.RotateLeft32(s1, 19)
	}
	for len(b) >= 4 {
		s0 += binary.LittleEndian.Uint32(b)
		bloco()
		b = b[4:]
	}
	final := uint32(0x80)
	for i := len(b) - 1; i >= 0; i-- {
		final = final<<8 | uint32(b[i])
	}
	s0 += final
	bloco()
	bloco()
	return uint64(s1)<<32 | uint64(s0)
}
