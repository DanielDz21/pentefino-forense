package remoto

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck // o NTLM define o hash da senha com MD4
)

// NTLMv2 para autenticação HTTP (MS-NLMP), sem assinatura nem cifragem de
// mensagens: a proteção do canal é do TLS.

const (
	ntlmUnicode    = 0x00000001
	ntlmPedirAlvo  = 0x00000004
	ntlmNTLM       = 0x00000200
	ntlmSempreAss  = 0x00008000
	ntlmSessaoExt  = 0x00080000
	ntlmInfoAlvo   = 0x00800000
	ntlm128        = 0x20000000
	ntlm56         = 0x80000000
	ntlmBandeiras  = ntlmUnicode | ntlmPedirAlvo | ntlmNTLM | ntlmSempreAss | ntlmSessaoExt | ntlmInfoAlvo | ntlm128 | ntlm56
	ntlmAssinatura = "NTLMSSP\x00"
)

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

// ntlmNegociar monta a mensagem 1.
func ntlmNegociar() []byte {
	m := make([]byte, 32)
	copy(m, ntlmAssinatura)
	binary.LittleEndian.PutUint32(m[8:], 1)
	binary.LittleEndian.PutUint32(m[12:], ntlmBandeiras)
	return m
}

// ntlmAutenticar lê o desafio (mensagem 2) e monta a resposta (mensagem 3).
func ntlmAutenticar(desafio []byte, usuario, senha string) ([]byte, error) {
	if len(desafio) < 48 || !bytes.HasPrefix(desafio, []byte(ntlmAssinatura)) || binary.LittleEndian.Uint32(desafio[8:]) != 2 {
		return nil, errors.New("desafio NTLM inválido")
	}
	servidor := desafio[24:32]
	var info []byte
	if n, off := int(binary.LittleEndian.Uint16(desafio[40:])), int(binary.LittleEndian.Uint32(desafio[44:])); n > 0 {
		if off < 48 || off+n > len(desafio) {
			return nil, errors.New("desafio NTLM inválido")
		}
		info = desafio[off : off+n]
	}
	dominio := ""
	if i := strings.Index(usuario, `\`); i >= 0 {
		dominio, usuario = usuario[:i], usuario[i+1:]
	} else if i := strings.Index(usuario, "@"); i >= 0 {
		dominio, usuario = usuario[i+1:], usuario[:i]
	}
	// hora do servidor, quando ele a informa (MsvAvTimestamp), senão a local
	hora := make([]byte, 8)
	binary.LittleEndian.PutUint64(hora, uint64(time.Now().UnixNano()/100+116444736000000000))
	for p := info; len(p) >= 4; {
		id, n := binary.LittleEndian.Uint16(p), int(binary.LittleEndian.Uint16(p[2:]))
		if id == 0 || 4+n > len(p) {
			break
		}
		if id == 7 && n == 8 {
			copy(hora, p[4:12])
		}
		p = p[4+n:]
	}
	cliente := make([]byte, 8)
	if _, err := rand.Read(cliente); err != nil {
		return nil, err
	}
	h4 := md4.New()
	h4.Write(utf16le(senha))
	mac := hmac.New(md5.New, h4.Sum(nil))
	mac.Write(utf16le(strings.ToUpper(usuario) + dominio))
	chaveV2 := mac.Sum(nil)

	blob := append([]byte{1, 1, 0, 0, 0, 0, 0, 0}, hora...)
	blob = append(blob, cliente...)
	blob = append(blob, 0, 0, 0, 0)
	blob = append(blob, info...)
	blob = append(blob, 0, 0, 0, 0)
	mac = hmac.New(md5.New, chaveV2)
	mac.Write(servidor)
	mac.Write(blob)
	respNT := append(mac.Sum(nil), blob...)

	// Com MsvAvTimestamp presente a resposta LM vai zerada (MS-NLMP 3.1.5.1.2).
	respLM := make([]byte, 24)
	dom, usr, est := utf16le(dominio), utf16le(usuario), utf16le("TRIAGEM")
	const cab = 64
	m := make([]byte, cab)
	copy(m, ntlmAssinatura)
	binary.LittleEndian.PutUint32(m[8:], 3)
	pos := cab
	campo := func(off int, b []byte) {
		binary.LittleEndian.PutUint16(m[off:], uint16(len(b)))
		binary.LittleEndian.PutUint16(m[off+2:], uint16(len(b)))
		binary.LittleEndian.PutUint32(m[off+4:], uint32(pos))
		pos += len(b)
	}
	campo(12, respLM)
	campo(20, respNT)
	campo(28, dom)
	campo(36, usr)
	campo(44, est)
	campo(52, nil) // chave de sessão: não usada
	binary.LittleEndian.PutUint32(m[60:], ntlmBandeiras&binary.LittleEndian.Uint32(desafio[20:])|ntlmUnicode|ntlmNTLM)
	for _, b := range [][]byte{respLM, respNT, dom, usr, est} {
		m = append(m, b...)
	}
	return m, nil
}
