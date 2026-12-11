package reputacao

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// VirusTotal consulta a API v3 (GET /files/<hash>). Só o hash é enviado.
type VirusTotal struct {
	Chave   string
	Base    string // vazio: https://www.virustotal.com/api/v3
	Cliente *http.Client
}

// minimoMaliciosoVT é a partir de quantos motores o arquivo é tratado como
// malicioso. Um ou dois motores isolados costumam ser falso positivo.
const minimoMaliciosoVT = 5

func (v *VirusTotal) Nome() string { return "virustotal" }

func (v *VirusTotal) Consultar(ctx context.Context, hash string) (Resposta, error) {
	base := v.Base
	if base == "" {
		base = "https://www.virustotal.com/api/v3"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/files/"+hash, nil)
	if err != nil {
		return Resposta{}, err
	}
	req.Header.Set("x-apikey", v.Chave)
	req.Header.Set("Accept", "application/json")
	resp, err := cliente(v.Cliente).Do(req)
	if err != nil {
		return Resposta{}, err
	}
	corpo, err := lerCorpo(resp)
	if err != nil {
		return Resposta{}, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return Resposta{}, nil
	case http.StatusTooManyRequests:
		return Resposta{}, ErrLimite
	case http.StatusUnauthorized, http.StatusForbidden:
		return Resposta{}, fmt.Errorf("chave recusada pelo VirusTotal (HTTP %d)", resp.StatusCode)
	default:
		return Resposta{}, fmt.Errorf("VirusTotal respondeu HTTP %d", resp.StatusCode)
	}
	var j struct {
		Data struct {
			Attributes struct {
				Stats  map[string]int `json:"last_analysis_stats"`
				Ameaca struct {
					Rotulo string `json:"suggested_threat_label"`
				} `json:"popular_threat_classification"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(corpo, &j); err != nil {
		return Resposta{}, fmt.Errorf("resposta do VirusTotal não entendida: %w", err)
	}
	st := j.Data.Attributes.Stats
	if st == nil {
		return Resposta{}, fmt.Errorf("resposta do VirusTotal sem o resultado dos motores")
	}
	total := 0
	for _, n := range st {
		if n > 0 {
			total += n
		}
	}
	mal := st["malicious"]
	r := Resposta{Encontrado: true, Malicioso: mal >= minimoMaliciosoVT,
		Resumo: fmt.Sprintf("apontado como malicioso por %d de %d motores", mal, total)}
	if rot := j.Data.Attributes.Ameaca.Rotulo; rot != "" && mal > 0 {
		r.Resumo += " (" + limpar(rot) + ")"
	}
	return r, nil
}

// limpar corta e tira caracteres de controle de texto vindo do serviço, que
// vai parar no relatório.
func limpar(s string) string {
	out := make([]rune, 0, len(s))
	for _, c := range s {
		if c < 0x20 || c == 0x7f {
			continue
		}
		out = append(out, c)
		if len(out) == 80 {
			break
		}
	}
	return string(out)
}
