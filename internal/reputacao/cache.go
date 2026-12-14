package reputacao

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// Cache guarda as respostas em arquivo, para não repetir consulta (os
// serviços têm cota) nem revelar de novo o mesmo hash.
type Cache struct {
	caminho string
	itens   map[string]Resposta
	mudou   bool
}

const (
	validadeEncontrado    = 7 * 24 * time.Hour
	validadeNaoEncontrado = 24 * time.Hour // arquivo novo pode aparecer no serviço depois
	maxCache              = 16 << 20
)

// AbrirCache lê o cache; arquivo ausente ou ilegível vira cache vazio.
// Caminho vazio dá um cache só em memória.
func AbrirCache(caminho string) *Cache {
	c := &Cache{caminho: caminho, itens: map[string]Resposta{}}
	if caminho == "" {
		return c
	}
	if info, err := os.Stat(caminho); err != nil || info.Size() > maxCache {
		return c
	}
	if b, err := os.ReadFile(caminho); err == nil {
		_ = json.Unmarshal(b, &c.itens)
		if c.itens == nil {
			c.itens = map[string]Resposta{}
		}
	}
	return c
}

// CaminhoPadraoDoCache fica na pasta de cache do usuário.
func CaminhoPadraoDoCache() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "pentefino-forense", "reputacao.json")
}

func (c *Cache) Buscar(fonte, hash string) (Resposta, bool) {
	if c == nil {
		return Resposta{}, false
	}
	r, ok := c.itens[fonte+"|"+hash]
	if !ok || r.Hash != hash || r.Fonte != fonte {
		return Resposta{}, false
	}
	validade := validadeNaoEncontrado
	if r.Encontrado {
		validade = validadeEncontrado
	}
	if time.Since(r.Quando) > validade {
		return Resposta{}, false
	}
	return r, true
}

func (c *Cache) Guardar(r Resposta) {
	if c == nil {
		return
	}
	c.itens[r.Fonte+"|"+r.Hash] = r
	c.mudou = true
}

// Gravar escreve o cache, só para o próprio usuário.
func (c *Cache) Gravar() error {
	if c == nil || c.caminho == "" || !c.mudou {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(c.caminho), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(c.itens)
	if err != nil {
		return err
	}
	tmp := c.caminho + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	c.mudou = false
	return os.Rename(tmp, c.caminho)
}
