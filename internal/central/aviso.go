package central

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/analysis"
)

// Aviso manda um POST JSON a um webhook quando um pacote merece atenção. O
// corpo padrão é {"text": "..."}, que os webhooks de entrada de bate-papo
// aceitam; com Campos, leva também os dados estruturados em "pentefino".
//
// O aviso nunca leva conteúdo de evidência: só máquina, caso, veredito, nota
// e os títulos dos achados mais graves.
type Aviso struct {
	URL       string
	APartirDe analysis.Severidade // pacote analisado só avisa deste nível para cima
	Campos    bool
	LinkBase  string // endereço público do painel, para o link do relatório (opcional)
	Cliente   *http.Client
}

// ValidarURLDoAviso exige https, a não ser para a própria máquina: a URL de
// um webhook é um segredo, e o aviso diz qual máquina está comprometida.
func ValidarURLDoAviso(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return errors.New("URL do aviso inválida")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if ip := net.ParseIP(u.Hostname()); u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
		return errors.New("a URL do aviso usa http://, sem TLS: só é aceita para a própria máquina (use https://)")
	}
	return errors.New("a URL do aviso deve começar com https://")
}

// DadosDoAviso é a parte estruturada do aviso.
type DadosDoAviso struct {
	Tipo      string   `json:"tipo"` // analise | quarentena | erro
	Host      string   `json:"host,omitempty"`
	Caso      string   `json:"caso,omitempty"`
	Arquivo   string   `json:"arquivo"`
	SHA256    string   `json:"sha256"`
	Nivel     string   `json:"nivel,omitempty"`
	Risco     int      `json:"risco,omitempty"`
	Veredito  string   `json:"veredito,omitempty"`
	Motivo    string   `json:"motivo,omitempty"`
	Achados   []string `json:"achados_mais_graves,omitempty"`
	Relatorio string   `json:"relatorio,omitempty"`
}

func (c *Central) avisar(reg Registro, res *analysis.Resultado) {
	a := c.cfg.Aviso
	if a == nil || a.URL == "" {
		return
	}
	// Máquina, caso e títulos vêm de dentro do pacote, que é dado de terceiros:
	// vão para o bate-papo da equipe sem quebras de linha nem texto longo.
	reg.Host, reg.Caso, reg.Arquivo, reg.Motivo = limpo(reg.Host, 80), limpo(reg.Caso, 80), limpo(reg.Arquivo, 200), limpo(reg.Motivo, 300)
	d := DadosDoAviso{Host: reg.Host, Caso: reg.Caso, Arquivo: reg.Arquivo, SHA256: reg.SHA256, Motivo: reg.Motivo}
	var texto string
	switch reg.Resultado {
	case ResAnalisado:
		if res == nil || res.Nivel < a.APartirDe {
			return
		}
		d.Tipo, d.Nivel, d.Risco, d.Veredito = "analise", reg.Nivel, reg.Risco, reg.Veredito
		for _, ach := range res.Achados {
			if len(d.Achados) == 3 || ach.Severidade < analysis.Alta {
				break
			}
			d.Achados = append(d.Achados, "["+ach.Severidade.String()+"] "+limpo(ach.Titulo, 200))
		}
		if a.LinkBase != "" {
			d.Relatorio = strings.TrimRight(a.LinkBase, "/") + "/painel/" + reg.Relatorio
		}
		texto = fmt.Sprintf("[pentefino] %s (caso %s): nível %s, risco %d. %s", reg.Host, reg.Caso, strings.ToUpper(reg.Nivel), reg.Risco, reg.Veredito)
		if len(d.Achados) > 0 {
			texto += "\nPrincipais achados:\n- " + strings.Join(d.Achados, "\n- ")
		}
		if d.Relatorio != "" {
			texto += "\nRelatório: " + d.Relatorio
		}
	case ResQuarentena:
		d.Tipo = "quarentena"
		texto = fmt.Sprintf("[pentefino] Pacote em QUARENTENA: %s. Motivo: %s. Pode ser transferência incompleta ou pacote adulterado; confira antes de pedir nova coleta.", reg.Arquivo, reg.Motivo)
	case ResErro:
		d.Tipo = "erro"
		texto = fmt.Sprintf("[pentefino] Pacote recebido mas não analisado: %s (%s). %s", reg.Arquivo, reg.Host, reg.Motivo)
	default:
		return
	}
	corpo := map[string]any{"text": texto}
	if a.Campos {
		corpo["pentefino"] = d
	}
	b, _ := json.Marshal(corpo)
	if err := a.enviar(b); err != nil {
		c.cfg.Log("aviso não entregue (%s): %v", reg.Arquivo, err)
		return
	}
	c.cfg.Log("aviso enviado (%s)", reg.Arquivo)
}

// enviar tenta três vezes, com prazo curto: a fila não pode parar por causa
// de um webhook lento.
func (a *Aviso) enviar(corpo []byte) error {
	cli := a.Cliente
	if cli == nil {
		cli = &http.Client{Timeout: 10 * time.Second}
	}
	var ultimo error
	for i := 0; i < 3; i++ {
		if i > 0 {
			time.Sleep(time.Duration(i) * time.Second)
		}
		ctx, cancelar := context.WithTimeout(context.Background(), 10*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.URL, bytes.NewReader(corpo))
		if err != nil {
			cancelar()
			return errors.New("URL do aviso inválida")
		}
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		resp, err := cli.Do(req)
		if err != nil {
			cancelar()
			// A mensagem do net/http traz a URL inteira, que é um segredo.
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err
			}
			ultimo = err
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		cancelar()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		ultimo = fmt.Errorf("o webhook respondeu %s", resp.Status)
		if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			break // não adianta repetir
		}
	}
	return ultimo
}

// limpo tira caracteres de controle e quebras de linha e corta o texto.
func limpo(s string, max int) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		if out = append(out, r); len(out) == max {
			out = append(out, '…')
			break
		}
	}
	return strings.TrimSpace(string(out))
}
