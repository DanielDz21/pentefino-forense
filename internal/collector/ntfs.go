package collector

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

// volumeNTFS lê o volume em modo bruto (\\.\C:), o que só é permitido a administradores.
type volumeNTFS struct {
	f           io.ReaderAt
	bytesSetor  int64
	tamCluster  int64
	mftLCN      int64
	tamRegistro int64
}

func abrirNTFS(r io.ReaderAt) (*volumeNTFS, error) {
	boot := make([]byte, 512)
	if _, err := r.ReadAt(boot, 0); err != nil {
		return nil, fmt.Errorf("lendo setor de boot: %w", err)
	}
	if string(boot[3:11]) != "NTFS    " {
		return nil, errors.New("o volume não é NTFS")
	}
	v := &volumeNTFS{f: r}
	v.bytesSetor = int64(binary.LittleEndian.Uint16(boot[0x0B:]))
	v.tamCluster = v.bytesSetor * int64(boot[0x0D])
	v.mftLCN = int64(binary.LittleEndian.Uint64(boot[0x30:]))
	if c := int8(boot[0x40]); c > 0 {
		v.tamRegistro = int64(c) * v.tamCluster
	} else {
		v.tamRegistro = 1 << uint(-c)
	}
	if v.bytesSetor < 512 || v.tamCluster == 0 || v.tamRegistro < 512 {
		return nil, errors.New("geometria NTFS inválida")
	}
	return v, nil
}

// aplicarFixups restaura os dois últimos bytes de cada setor do registro (update sequence array).
func aplicarFixups(reg []byte, bytesSetor int64) error {
	if string(reg[0:4]) != "FILE" {
		return errors.New("registro MFT sem assinatura FILE")
	}
	usaOff := int(binary.LittleEndian.Uint16(reg[4:]))
	usaQtd := int(binary.LittleEndian.Uint16(reg[6:]))
	if usaOff+2*usaQtd > len(reg) {
		return errors.New("update sequence array inválido")
	}
	for i := 1; i < usaQtd; i++ {
		fim := i*int(bytesSetor) - 2
		if fim+2 > len(reg) {
			break
		}
		copy(reg[fim:fim+2], reg[usaOff+2*i:usaOff+2*i+2])
	}
	return nil
}

type trecho struct{ lcn, clusters int64 }

// runsDoMFT localiza o atributo $DATA do registro 0 ($MFT) e decodifica seus data runs.
func (v *volumeNTFS) runsDoMFT() ([]trecho, int64, error) {
	reg := make([]byte, v.tamRegistro)
	if _, err := v.f.ReadAt(reg, v.mftLCN*v.tamCluster); err != nil {
		return nil, 0, fmt.Errorf("lendo registro 0 da MFT: %w", err)
	}
	if err := aplicarFixups(reg, v.bytesSetor); err != nil {
		return nil, 0, err
	}
	off := int(binary.LittleEndian.Uint16(reg[0x14:]))
	for off+16 <= len(reg) {
		tipo := binary.LittleEndian.Uint32(reg[off:])
		if tipo == 0xFFFFFFFF {
			break
		}
		tam := int(binary.LittleEndian.Uint32(reg[off+4:]))
		if tam <= 0 || off+tam > len(reg) {
			return nil, 0, errors.New("atributo com tamanho inválido")
		}
		if tipo == 0x20 {
			return nil, 0, errors.New("MFT com $ATTRIBUTE_LIST (muito fragmentada): ainda não suportado")
		}
		if tipo == 0x80 && reg[off+8] == 1 && reg[off+9] == 0 {
			a := reg[off : off+tam]
			runOff := int(binary.LittleEndian.Uint16(a[0x20:]))
			tamReal := int64(binary.LittleEndian.Uint64(a[0x30:]))
			runs, err := decodificarRuns(a[runOff:])
			return runs, tamReal, err
		}
		off += tam
	}
	return nil, 0, errors.New("atributo $DATA da MFT não encontrado")
}

func decodificarRuns(b []byte) ([]trecho, error) {
	var out []trecho
	var lcn int64
	for i := 0; i < len(b) && b[i] != 0; {
		h := b[i]
		nl, no := int(h&0x0F), int(h>>4)
		i++
		if nl == 0 || nl > 8 || no > 8 || i+nl+no > len(b) {
			return nil, errors.New("data run inválido")
		}
		var n int64
		for k := nl - 1; k >= 0; k-- {
			n = n<<8 | int64(b[i+k])
		}
		i += nl
		if no == 0 {
			out = append(out, trecho{-1, n}) // esparso
			continue
		}
		var d int64
		for k := no - 1; k >= 0; k-- {
			d = d<<8 | int64(b[i+k])
		}
		if b[i+no-1]&0x80 != 0 { // extensão de sinal
			d -= int64(1) << (8 * uint(no))
		}
		i += no
		lcn += d
		out = append(out, trecho{lcn, n})
	}
	return out, nil
}

// copiarMFT grava a $MFT do volume do sistema lida diretamente do disco.
func copiarMFT(ctx context.Context, _ Env, w io.Writer) error {
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	f, err := os.Open(`\\.\` + drive)
	if err != nil {
		return fmt.Errorf("abrindo volume %s em modo bruto: %w", drive, err)
	}
	defer f.Close()
	return extrairMFT(ctx, f, w)
}

func extrairMFT(ctx context.Context, r io.ReaderAt, w io.Writer) error {
	v, err := abrirNTFS(r)
	if err != nil {
		return err
	}
	runs, tamReal, err := v.runsDoMFT()
	if err != nil {
		return err
	}
	buf := make([]byte, 4<<20-(4<<20)%v.tamCluster)
	var escrito int64
	for _, t := range runs {
		bytesRun := t.clusters * v.tamCluster
		for pos := int64(0); pos < bytesRun && escrito < tamReal; {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			n := min(int64(len(buf)), bytesRun-pos)
			chunk := buf[:n]
			if t.lcn < 0 {
				clear(chunk)
			} else if _, err := r.ReadAt(chunk, t.lcn*v.tamCluster+pos); err != nil && !errors.Is(err, io.EOF) {
				return fmt.Errorf("lendo cluster %d: %w", t.lcn+pos/v.tamCluster, err)
			}
			if resta := tamReal - escrito; n > resta {
				chunk = chunk[:resta]
			}
			if _, err := w.Write(chunk); err != nil {
				return err
			}
			escrito += int64(len(chunk))
			pos += n
		}
	}
	if escrito != tamReal {
		return fmt.Errorf("MFT incompleta: %d de %d bytes", escrito, tamReal)
	}
	return nil
}
