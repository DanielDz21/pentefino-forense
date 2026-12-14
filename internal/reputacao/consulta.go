package reputacao

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Resposta é o que um serviço de reputação disse sobre um hash.
type Resposta struct {
	Hash       string    `json:"hash"`
	Fonte      string    `json:"fonte"`
	Encontrado bool      `json:"encontrado"`
	Malicioso  bool      `json:"malicioso"`
	Resumo     string    `json:"resumo,omitempty"` // "41 de 70 motores", família, tipo
	Quando     time.Time `json:"consultado_em_utc"`
}

// Fonte é um serviço de reputação de hashes.
type Fonte interface {
	Nome() string
	// Consultar pergunta por um SHA-256. Hash desconhecido não é erro:
	// devolve Encontrado falso.
	Consultar(ctx context.Context, sha256 string) (Resposta, error)
}

// ErrLimite indica que o serviço recusou por limite de consultas: não adianta
// continuar perguntando nesta análise.
var ErrLimite = errors.New("limite de consultas do serviço atingido")

// Variáveis de ambiente com a chave de cada serviço. A chave não vai em
// argumento de linha de comando, que fica no histórico e na lista de processos.
const (
	VarVirusTotal    = "PENTEFINO_VT_CHAVE"
	VarMalwareBazaar = "PENTEFINO_MB_CHAVE"
)

// Nova devolve a fonte pedida, com a chave lida do ambiente.
func Nova(nome string) (Fonte, error) {
	switch strings.ToLower(strings.TrimSpace(nome)) {
	case "virustotal", "vt":
		chave := strings.TrimSpace(os.Getenv(VarVirusTotal))
		if chave == "" {
			return nil, fmt.Errorf("defina a variável de ambiente %s com a chave da API do VirusTotal", VarVirusTotal)
		}
		return &VirusTotal{Chave: chave}, nil
	case "malwarebazaar", "mb":
		chave := strings.TrimSpace(os.Getenv(VarMalwareBazaar))
		if chave == "" {
			return nil, fmt.Errorf("defina a variável de ambiente %s com a chave (Auth-Key) do abuse.ch", VarMalwareBazaar)
		}
		return &MalwareBazaar{Chave: chave}, nil
	}
	return nil, fmt.Errorf("serviço de reputação desconhecido: %q (use virustotal ou malwarebazaar)", nome)
}

// maxResposta limita o que se lê de uma resposta: o serviço é de terceiros.
const maxResposta = 4 << 20

func cliente(c *http.Client) *http.Client {
	if c != nil {
		return c
	}
	return &http.Client{Timeout: 20 * time.Second}
}

func lerCorpo(resp *http.Response) ([]byte, error) {
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, maxResposta))
}

// Resultado de uma rodada de consultas.
type Resultado struct {
	Fonte       string     `json:"fonte"`
	Respostas   []Resposta `json:"respostas,omitempty"`
	Consultados int        `json:"consultados_no_servico"`
	DoCache     int        `json:"respondidos_pelo_cache"`
	Pulados     int        `json:"nao_consultados"`
	Avisos      []string   `json:"-"`
}

// ConsultarTodos pergunta pelos hashes, na ordem dada (os mais importantes
// primeiro), até o limite. Usa e alimenta o cache. Erro de rede ou de limite
// vira aviso e interrompe as consultas; o que já foi respondido vale.
func ConsultarTodos(ctx context.Context, f Fonte, hashes []string, cache *Cache, limite int, intervalo time.Duration) Resultado {
	res := Resultado{Fonte: f.Nome()}
	vistos := map[string]bool{}
	parou := false
	for _, h := range hashes {
		h = strings.ToLower(h)
		if !EhSHA256(h) || vistos[h] {
			continue
		}
		vistos[h] = true
		if r, ok := cache.Buscar(f.Nome(), h); ok {
			res.Respostas = append(res.Respostas, r)
			res.DoCache++
			continue
		}
		if parou || res.Consultados >= limite || ctx.Err() != nil {
			res.Pulados++
			continue
		}
		if res.Consultados > 0 && intervalo > 0 {
			select {
			case <-time.After(intervalo):
			case <-ctx.Done():
				res.Pulados++
				continue
			}
		}
		res.Consultados++
		r, err := f.Consultar(ctx, h)
		if err != nil {
			res.Consultados--
			res.Pulados++
			parou = true
			res.Avisos = append(res.Avisos, fmt.Sprintf("Consulta de reputação em %s interrompida: %v", f.Nome(), err))
			continue
		}
		r.Hash, r.Fonte, r.Quando = h, f.Nome(), time.Now().UTC()
		cache.Guardar(r)
		res.Respostas = append(res.Respostas, r)
	}
	if res.Pulados > 0 && !parou {
		res.Avisos = append(res.Avisos, fmt.Sprintf("Reputação em %s: %d hash(es) não consultado(s) por causa do limite de %d consultas por análise.", f.Nome(), res.Pulados, limite))
	}
	if err := cache.Gravar(); err != nil {
		res.Avisos = append(res.Avisos, "Cache de reputação não gravado: "+err.Error())
	}
	return res
}
