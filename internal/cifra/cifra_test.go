package cifra

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

func TestCifrarEDecifrar(t *testing.T) {
	d := t.TempDir()
	priv, pub, err := GerarChaves(filepath.Join(d, "chaves"))
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(priv); info.Mode().Perm() != 0o600 && os.PathSeparator == '/' {
		t.Errorf("chave privada com permissão %v", info.Mode().Perm())
	}
	if _, _, err := GerarChaves(filepath.Join(d, "chaves")); err == nil {
		t.Error("não deveria sobrescrever um par de chaves existente")
	}
	conteudo := bytes.Repeat([]byte("evidência do caso 2027-001\n"), 200000) // ~5 MB, vários blocos
	claro := filepath.Join(d, "pacote.zip")
	os.WriteFile(claro, conteudo, 0o640)
	soma := sha256.Sum256(conteudo)

	rs, textos, err := Destinatarios(pub)
	if err != nil || len(rs) != 1 || !strings.HasPrefix(textos[0], "age1") {
		t.Fatalf("destinatários: %v %v", textos, err)
	}
	cif := claro + Extensao
	somaCif, err := Cifrar(claro, cif, rs)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(cif)
	got := sha256.Sum256(b)
	if hex.EncodeToString(got[:]) != somaCif || !Cifrado(cif) || Cifrado(claro) || bytes.Contains(b, []byte("evidência do caso")) {
		t.Fatal("arquivo cifrado inesperado")
	}
	if _, err := Cifrar(claro, cif, rs); err == nil {
		t.Error("não deveria sobrescrever o pacote cifrado")
	}

	ids, err := Identidades(priv)
	if err != nil {
		t.Fatal(err)
	}
	volta := filepath.Join(d, "volta.zip")
	somaVolta, err := Decifrar(cif, volta, ids)
	if err != nil || somaVolta != hex.EncodeToString(soma[:]) {
		t.Fatalf("decifrar: %v %s", err, somaVolta)
	}

	// Sem a chave privada certa não abre, e nada fica gravado.
	outra, _ := age.GenerateX25519Identity()
	errado := filepath.Join(d, "errado.zip")
	if _, err := Decifrar(cif, errado, []age.Identity{outra}); err == nil || !strings.Contains(err.Error(), "não abre") {
		t.Errorf("chave errada: %v", err)
	}
	// Um byte alterado no meio é detectado, e o resultado parcial é apagado.
	b[len(b)/2] ^= 1
	ruim := filepath.Join(d, "ruim.age")
	os.WriteFile(ruim, b, 0o640)
	if _, err := Decifrar(ruim, errado, ids); err == nil {
		t.Error("alteração não detectada")
	}
	if _, err := os.Stat(errado); err == nil {
		t.Error("sobrou arquivo de uma decifragem que falhou")
	}
}

func TestDestinatarios(t *testing.T) {
	a, _ := age.GenerateX25519Identity()
	b, _ := age.GenerateX25519Identity()
	arq := filepath.Join(t.TempDir(), "equipe.txt")
	os.WriteFile(arq, []byte("# analista 1\n"+a.Recipient().String()+"\n\n"), 0o644)
	rs, _, err := Destinatarios(arq + ", " + b.Recipient().String())
	if err != nil || len(rs) != 2 {
		t.Fatalf("%d destinatários, erro %v", len(rs), err)
	}
	for _, ruim := range []string{"", "age1invalida", a.String(), filepath.Join(t.TempDir(), "nao-existe")} {
		if _, _, err := Destinatarios(ruim); err == nil {
			t.Errorf("deveria recusar %q", resumo(ruim))
		}
	}
	if _, _, err := Destinatarios(a.String()); err == nil || !strings.Contains(err.Error(), "PRIVADA") {
		t.Errorf("chave privada no lugar da pública: %v", err)
	}
}
