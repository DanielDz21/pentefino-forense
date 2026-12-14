package collector

import (
	"bytes"
	"context"
	"testing"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/mft"
)

// A árvore de diretórios montada a partir da $MFT extraída precisa dar, para
// cada arquivo do volume de teste, o mesmo caminho que o ntfs-3g montou.
func TestArvoreDaMFTBateComOVolume(t *testing.T) {
	img, esperado := imagemFragmentada(t)
	var bruta bytes.Buffer
	if err := extrairMFT(context.Background(), img, &bruta); err != nil {
		t.Fatal(err)
	}
	arvore := mft.NovaArvore()
	if err := arvore.CarregarDiretorios(bytes.NewReader(bruta.Bytes())); err != nil {
		t.Fatal(err)
	}
	caminhos := map[string]bool{}
	total := 0
	err := mft.Percorrer(bytes.NewReader(bruta.Bytes()), func(x mft.Registro) error {
		if !x.EmUso || x.Diretorio || x.Extensao {
			return nil
		}
		total++
		dir, ok := arvore.Caminho(x.Pai, x.SeqPai)
		if !ok {
			t.Errorf("diretório de %q (registro %d) não resolvido: %s", x.Nome, x.Entrada, dir)
		}
		caminhos[dir+`\`+x.Nome] = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if total < 7000 {
		t.Errorf("esperava mais de 7 mil arquivos na $MFT de teste; vieram %d", total)
	}
	for c := range esperado {
		if c[0] != '\\' {
			continue // entradas descritivas ($MFT e $J), sem caminho
		}
		if i := bytes.IndexByte([]byte(c), ':'); i >= 0 {
			c = c[:i] // stream nomeado: confere o arquivo
		}
		if !caminhos[c] {
			t.Errorf("caminho %q do volume não saiu da $MFT", c)
		}
	}
}
