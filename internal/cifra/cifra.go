// Package cifra protege o pacote de evidência com a chave pública da equipe,
// para que ele possa ficar no equipamento investigado, numa pasta de rede ou
// num armazenamento de terceiros sem expor o conteúdo.
//
// O formato é o age (https://age-encryption.org/v1), com destinatários
// X25519: o pacote cifrado também abre com a ferramenta "age" comum, sem
// depender deste programa.
package cifra

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
)

const (
	// Extensao é acrescentada ao nome do pacote cifrado.
	Extensao         = ".age"
	ArquivoPrivada   = "pentefino_cifra_chave_privada.txt"
	ArquivoPublica   = "pentefino_cifra_chave_publica.txt"
	prefixoPublica   = "age1"
	prefixoPrivada   = "AGE-SECRET-KEY-1"
	cabecalhoCifrado = "age-encryption.org/v1"
)

// GerarChaves cria um par de chaves de cifragem em dir. A privada fica com a
// equipe; a pública vai com o coletor.
func GerarChaves(dir string) (privada, publica string, err error) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", "", err
	}
	privada, publica = filepath.Join(dir, ArquivoPrivada), filepath.Join(dir, ArquivoPublica)
	grava := func(caminho, texto string, modo os.FileMode) error {
		f, err := os.OpenFile(caminho, os.O_CREATE|os.O_EXCL|os.O_WRONLY, modo)
		if err != nil {
			return err
		}
		if _, err := f.WriteString(texto); err != nil {
			f.Close()
			return err
		}
		return f.Close()
	}
	quando := time.Now().UTC().Format(time.RFC3339)
	if err := grava(privada, fmt.Sprintf("# pentefino-forense: chave PRIVADA de cifragem, criada em %s\n# chave pública: %s\n%s\n", quando, id.Recipient(), id), 0o600); err != nil {
		return "", "", err
	}
	if err := grava(publica, fmt.Sprintf("# pentefino-forense: chave pública de cifragem, criada em %s\n%s\n", quando, id.Recipient()), 0o644); err != nil {
		return "", "", err
	}
	return privada, publica, nil
}

func linhasUteis(texto string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(texto))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// Destinatarios interpreta o valor de -cifrar: uma ou mais chaves públicas
// (age1...) separadas por vírgula, ou o caminho de um arquivo com uma chave
// por linha. Devolve também as chaves em texto, para o registro.
func Destinatarios(valor string) ([]age.Recipient, []string, error) {
	var textos []string
	for _, parte := range strings.Split(valor, ",") {
		parte = strings.TrimSpace(parte)
		if parte == "" {
			continue
		}
		if strings.HasPrefix(parte, prefixoPrivada) {
			return nil, nil, errors.New("isto é uma chave PRIVADA; para cifrar use a chave pública (age1...)")
		}
		if strings.HasPrefix(parte, prefixoPublica) {
			textos = append(textos, parte)
			continue
		}
		b, err := os.ReadFile(parte)
		if err != nil {
			return nil, nil, fmt.Errorf("chave pública de cifragem: %w", err)
		}
		textos = append(textos, linhasUteis(string(b))...)
	}
	if len(textos) == 0 {
		return nil, nil, errors.New("nenhuma chave pública de cifragem informada")
	}
	var rs []age.Recipient
	for _, t := range textos {
		if strings.HasPrefix(t, prefixoPrivada) {
			return nil, nil, errors.New("isto é uma chave PRIVADA; para cifrar use a chave pública (age1...)")
		}
		r, err := age.ParseX25519Recipient(t)
		if err != nil {
			return nil, nil, fmt.Errorf("chave pública de cifragem inválida %q: %w", resumo(t), err)
		}
		rs = append(rs, r)
	}
	return rs, textos, nil
}

// Identidades lê o arquivo da chave privada de cifragem.
func Identidades(caminho string) ([]age.Identity, error) {
	b, err := os.ReadFile(caminho)
	if err != nil {
		return nil, fmt.Errorf("chave privada de cifragem: %w", err)
	}
	var ids []age.Identity
	for _, l := range linhasUteis(string(b)) {
		id, err := age.ParseX25519Identity(l)
		if err != nil {
			return nil, fmt.Errorf("chave privada de cifragem inválida em %s", caminho)
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("nenhuma chave privada em %s", caminho)
	}
	return ids, nil
}

func resumo(s string) string {
	if len(s) > 16 {
		return s[:16] + "…"
	}
	return s
}

// Cifrar grava em destino o conteúdo de origem cifrado para os destinatários
// e devolve o SHA-256 do arquivo cifrado. Não sobrescreve um destino existente.
func Cifrar(origem, destino string, rs []age.Recipient) (string, error) {
	in, err := os.Open(origem)
	if err != nil {
		return "", err
	}
	defer in.Close()
	out, err := os.OpenFile(destino, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	falha := func(err error) (string, error) {
		out.Close()
		os.Remove(destino)
		return "", err
	}
	w, err := age.Encrypt(io.MultiWriter(out, h), rs...)
	if err != nil {
		return falha(err)
	}
	if _, err := io.Copy(w, in); err != nil {
		return falha(err)
	}
	if err := w.Close(); err != nil {
		return falha(err)
	}
	if err := out.Sync(); err != nil {
		return falha(err)
	}
	if err := out.Close(); err != nil {
		os.Remove(destino)
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Decifrar grava em destino o conteúdo original e devolve o SHA-256 dele. Se
// a chave não serve ou o arquivo foi alterado, nada fica gravado.
func Decifrar(origem, destino string, ids []age.Identity) (string, error) {
	in, err := os.Open(origem)
	if err != nil {
		return "", err
	}
	defer in.Close()
	r, err := age.Decrypt(bufio.NewReaderSize(in, 1<<16), ids...)
	if err != nil {
		var semChave *age.NoIdentityMatchError
		if errors.As(err, &semChave) {
			return "", errors.New("a chave privada informada não abre este pacote (ele foi cifrado para outra chave)")
		}
		return "", fmt.Errorf("pacote cifrado inválido: %w", err)
	}
	out, err := os.OpenFile(destino, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, h), r); err != nil {
		out.Close()
		os.Remove(destino)
		return "", fmt.Errorf("pacote cifrado corrompido ou alterado: %w", err)
	}
	if err := out.Close(); err != nil {
		os.Remove(destino)
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Cifrado diz se o arquivo começa com o cabeçalho do formato age.
func Cifrado(caminho string) bool {
	f, err := os.Open(caminho)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, len(cabecalhoCifrado))
	_, err = io.ReadFull(f, b)
	return err == nil && string(b) == cabecalhoCifrado
}
