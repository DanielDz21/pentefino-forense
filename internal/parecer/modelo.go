package parecer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Modelo é quem escreve a explicação.
type Modelo interface {
	// Gerar devolve o texto e o nome do modelo que respondeu.
	Gerar(ctx context.Context, instrucoes, pedido string) (texto, modelo string, err error)
	// Destino diz, para o registro, para onde o resumo vai.
	Destino() string
}

const (
	OllamaPadrao    = "http://127.0.0.1:11434"
	AnthropicPadrao = "https://api.anthropic.com"
	// ModeloAnthropic é o modelo usado com -externo quando nenhum é informado.
	ModeloAnthropic = "claude-opus-5-5"
	versaoAnthropic = "2026-10-21"
	betaReserva     = "server-side-fallback-2026-07-01"
	maxResposta     = 4 << 20
)

var clienteHTTP = &http.Client{Timeout: 15 * time.Minute}

// NaPropriaMaquina diz se o endereço aponta para esta máquina. Só então o
// resumo não sai dela.
func NaPropriaMaquina(endereco string) bool {
	u, err := url.Parse(endereco)
	if err != nil || u.Hostname() == "" {
		return false
	}
	h := u.Hostname()
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.IsLoopback()
}

func postar(ctx context.Context, endereco string, cab map[string]string, corpo any) (int, http.Header, []byte, error) {
	dados, err := json.Marshal(corpo)
	if err != nil {
		return 0, nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endereco, bytes.NewReader(dados))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range cab {
		req.Header.Set(k, v)
	}
	resp, err := clienteHTTP.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	resposta, err := io.ReadAll(io.LimitReader(resp.Body, maxResposta))
	return resp.StatusCode, resp.Header, resposta, err
}

// Ollama fala com um servidor Ollama (por padrão, o desta máquina).
type Ollama struct {
	Endereco string
	Modelo   string // vazio: o primeiro modelo instalado
}

func (o *Ollama) Destino() string { return "Ollama em " + o.Endereco }

func (o *Ollama) Gerar(ctx context.Context, instrucoes, pedido string) (string, string, error) {
	base := strings.TrimRight(o.Endereco, "/")
	modelo := o.Modelo
	if modelo == "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/tags", nil)
		if err != nil {
			return "", "", err
		}
		resp, err := clienteHTTP.Do(req)
		if err != nil {
			return "", "", erroOllama(base, err)
		}
		defer resp.Body.Close()
		var lista struct {
			Models []struct {
				Name string `json:"name"`
			} `json:"models"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxResposta)).Decode(&lista); err != nil || len(lista.Models) == 0 {
			return "", "", fmt.Errorf("o Ollama em %s não tem modelo instalado: instale um (por exemplo \"ollama pull <modelo>\") ou informe -modelo", base)
		}
		modelo = lista.Models[0].Name
	}
	status, _, corpo, err := postar(ctx, base+"/api/chat", nil, map[string]any{
		"model": modelo, "stream": false,
		"messages": []map[string]string{{"role": "system", "content": instrucoes}, {"role": "user", "content": pedido}},
	})
	if err != nil {
		return "", "", erroOllama(base, err)
	}
	var r struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		Error string `json:"error"`
	}
	_ = json.Unmarshal(corpo, &r)
	if status != http.StatusOK || r.Error != "" {
		return "", "", fmt.Errorf("o Ollama respondeu %d: %s", status, curto(r.Error+" "+string(corpo), 300))
	}
	if strings.TrimSpace(r.Message.Content) == "" {
		return "", "", fmt.Errorf("o modelo %s devolveu resposta vazia", modelo)
	}
	return r.Message.Content, modelo, nil
}

func erroOllama(base string, err error) error {
	var op *net.OpError
	if errors.As(err, &op) {
		return fmt.Errorf("não consegui falar com o Ollama em %s (%v): ele está rodando? Para usar a API da Anthropic, informe -externo", base, op.Err)
	}
	return fmt.Errorf("Ollama em %s: %w", base, err)
}

// Anthropic fala com a API de mensagens da Anthropic por HTTP. O resumo sai
// da máquina: o comando só chega aqui com -externo e confirmação.
type Anthropic struct {
	Endereco string // vazio: AnthropicPadrao
	Chave    string
	Modelo   string // vazio: ModeloAnthropic
	// Espera é o intervalo base entre tentativas (os testes diminuem).
	Espera time.Duration
}

func (c *Anthropic) Destino() string {
	return "API da Anthropic (" + c.endereco() + "), fora desta máquina"
}

func (c *Anthropic) endereco() string {
	if c.Endereco != "" {
		return strings.TrimRight(c.Endereco, "/")
	}
	return AnthropicPadrao
}

type respostaAnthropic struct {
	Model   string `json:"model"`
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StopReason  string `json:"stop_reason"`
	StopDetails *struct {
		Category    string `json:"category"`
		Explanation string `json:"explanation"`
	} `json:"stop_details"`
	Error *struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	} `json:"error"`
	RequestID string `json:"request_id"`
}

func (c *Anthropic) Gerar(ctx context.Context, instrucoes, pedido string) (string, string, error) {
	if c.Chave == "" {
		return "", "", fmt.Errorf("falta a chave da API: defina a variável de ambiente ANTHROPIC_API_KEY (a chave nunca vai em opção de linha de comando)")
	}
	modelo := c.Modelo
	if modelo == "" {
		modelo = ModeloAnthropic
	}
	espera := c.Espera
	if espera == 0 {
		espera = 3 * time.Second
	}
	corpo := map[string]any{
		"model": modelo, "max_tokens": 16000, "system": instrucoes,
		"output_config": map[string]any{"effort": "medium"},
		"messages":      []map[string]string{{"role": "user", "content": pedido}},
		// Se o modelo recusar por política, a própria API tenta o modelo de reserva.
		"fallbacks": "default",
	}
	cab := map[string]string{"x-api-key": c.Chave, "anthropic-version": versaoAnthropic, "anthropic-beta": betaReserva}
	for tentativa := 0; ; tentativa++ {
		status, cabResp, dados, err := postar(ctx, c.endereco()+"/v1/messages", cab, corpo)
		if err != nil {
			return "", "", fmt.Errorf("API da Anthropic: %w", err)
		}
		var r respostaAnthropic
		if err := json.Unmarshal(dados, &r); err != nil && status == http.StatusOK {
			return "", "", fmt.Errorf("API da Anthropic: resposta que não é JSON (%d bytes)", len(dados))
		}
		msg := ""
		if r.Error != nil {
			msg = r.Error.Type + ": " + r.Error.Message
		}
		switch {
		case status == http.StatusOK:
			return lerResposta(&r, modelo)
		case status == http.StatusBadRequest && cab["anthropic-beta"] != "" && strings.Contains(msg, "anthropic-beta"):
			// A conta não tem o recurso de reserva: segue sem ele.
			delete(cab, "anthropic-beta")
			delete(corpo, "fallbacks")
			continue
		case (status == http.StatusTooManyRequests || status >= 500) && tentativa < 2:
			d := espera << tentativa
			if s, err := strconv.Atoi(cabResp.Get("retry-after")); err == nil && s > 0 && s <= 120 {
				d = time.Duration(s) * time.Second
			}
			select {
			case <-ctx.Done():
				return "", "", ctx.Err()
			case <-time.After(d):
			}
			continue
		case status == http.StatusUnauthorized:
			return "", "", fmt.Errorf("a API recusou a chave (401): confira ANTHROPIC_API_KEY")
		case status == http.StatusForbidden, status == http.StatusPaymentRequired:
			return "", "", fmt.Errorf("a API recusou o pedido (%d, %s): confira permissão e créditos da conta", status, msg)
		case status == http.StatusNotFound:
			return "", "", fmt.Errorf("a API não conhece o modelo %q (404): confira -modelo", modelo)
		case status == http.StatusTooManyRequests:
			return "", "", fmt.Errorf("a API está limitando os pedidos desta conta (429): tente de novo mais tarde")
		case status >= 500:
			return "", "", fmt.Errorf("a API está fora ou sobrecarregada (%d): tente de novo mais tarde", status)
		default:
			return "", "", fmt.Errorf("a API recusou o pedido (%d): %s (pedido %s)", status, curto(msg, 300), r.RequestID)
		}
	}
}

func lerResposta(r *respostaAnthropic, pedido string) (string, string, error) {
	if r.StopReason == "refusal" {
		cat := ""
		if r.StopDetails != nil && r.StopDetails.Category != "" {
			cat = " (categoria " + r.StopDetails.Category + ")"
		}
		return "", "", fmt.Errorf("o modelo recusou o pedido%s: nenhum parecer foi gerado. O resumo de um incidente pode esbarrar nos filtros de segurança; tente o modelo local", cat)
	}
	var b strings.Builder
	for _, bloco := range r.Content {
		if bloco.Type == "text" {
			b.WriteString(bloco.Text)
		}
	}
	texto := strings.TrimSpace(b.String())
	if texto == "" {
		return "", "", fmt.Errorf("a API devolveu resposta sem texto (parada: %s)", r.StopReason)
	}
	if r.StopReason == "max_tokens" {
		texto += "\n\n(O texto foi cortado pelo limite de tamanho da resposta.)"
	}
	modelo := r.Model
	if modelo == "" {
		modelo = pedido
	}
	return texto, modelo, nil
}
