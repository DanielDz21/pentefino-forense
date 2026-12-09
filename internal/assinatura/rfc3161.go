package assinatura

import (
	"bytes"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"time"
)

var oidSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}

type algoritmo struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type messageImprint struct {
	HashAlgorithm algoritmo
	HashedMessage []byte
}

type timeStampReq struct {
	Version        int
	MessageImprint messageImprint
	Nonce          *big.Int `asn1:"optional"`
	CertReq        bool     `asn1:"optional"`
}

// InfoCarimbo traz os campos principais do TSTInfo.
type InfoCarimbo struct {
	Horario  time.Time
	Serial   *big.Int
	Politica asn1.ObjectIdentifier
	Hash     []byte
}

// ConfereCom informa se o carimbo foi emitido para este hash SHA-256.
func (i *InfoCarimbo) ConfereCom(digest []byte) bool { return bytes.Equal(i.Hash, digest) }

// Carimbar solicita um carimbo do tempo RFC 3161 para o hash SHA-256 informado.
func Carimbar(url string, digest []byte) ([]byte, *InfoCarimbo, error) {
	nonce, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	req, err := asn1.Marshal(timeStampReq{Version: 1, MessageImprint: messageImprint{
		HashAlgorithm: algoritmo{Algorithm: oidSHA256, Parameters: asn1.NullRawValue}, HashedMessage: digest},
		Nonce: nonce, CertReq: true})
	if err != nil {
		return nil, nil, err
	}
	cli := &http.Client{Timeout: 30 * time.Second}
	resp, err := cli.Post(url, "application/timestamp-query", bytes.NewReader(req))
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("TSA respondeu HTTP %d", resp.StatusCode)
	}
	token, err := tokenDaResposta(body)
	if err != nil {
		return nil, nil, err
	}
	info, err := LerCarimbo(token)
	if err != nil {
		return nil, nil, err
	}
	if !info.ConfereCom(digest) {
		return nil, nil, errors.New("a TSA devolveu carimbo para outro hash")
	}
	return token, info, nil
}

// tokenDaResposta extrai o TimeStampToken (ContentInfo CMS) da TimeStampResp.
func tokenDaResposta(b []byte) ([]byte, error) {
	var resp struct {
		Status struct {
			Status int
			Rest   asn1.RawValue `asn1:"optional"`
		}
		Token asn1.RawValue `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(b, &resp); err != nil {
		return nil, fmt.Errorf("resposta da TSA inválida: %w", err)
	}
	if resp.Status.Status != 0 && resp.Status.Status != 1 {
		return nil, fmt.Errorf("TSA recusou o pedido (status %d)", resp.Status.Status)
	}
	if len(resp.Token.FullBytes) == 0 {
		return nil, errors.New("resposta da TSA sem carimbo")
	}
	return resp.Token.FullBytes, nil
}

// LerCarimbo interpreta um TimeStampToken (ou uma TimeStampResp completa) e
// devolve o TSTInfo. A cadeia de certificados da TSA não é validada aqui:
// para isso use `openssl ts -verify` (veja docs/ASSINATURA.md).
func LerCarimbo(b []byte) (*InfoCarimbo, error) {
	if t, err := tokenDaResposta(b); err == nil {
		b = t
	}
	var ci struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(b, &ci); err != nil {
		return nil, fmt.Errorf("carimbo inválido: %w", err)
	}
	var sd struct {
		Version    int
		DigestAlgs asn1.RawValue
		Encap      struct {
			Type    asn1.ObjectIdentifier
			Content asn1.RawValue `asn1:"explicit,optional,tag:0"`
		}
	}
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, fmt.Errorf("SignedData inválido: %w", err)
	}
	var octets []byte
	if _, err := asn1.Unmarshal(sd.Encap.Content.Bytes, &octets); err != nil {
		return nil, fmt.Errorf("conteúdo do carimbo inválido: %w", err)
	}
	var tst struct {
		Version        int
		Policy         asn1.ObjectIdentifier
		MessageImprint messageImprint
		Serial         *big.Int
		GenTime        time.Time `asn1:"generalized"`
	}
	if _, err := asn1.Unmarshal(octets, &tst); err != nil {
		return nil, fmt.Errorf("TSTInfo inválido: %w", err)
	}
	return &InfoCarimbo{Horario: tst.GenTime.UTC(), Serial: tst.Serial, Politica: tst.Policy, Hash: tst.MessageImprint.HashedMessage}, nil
}
