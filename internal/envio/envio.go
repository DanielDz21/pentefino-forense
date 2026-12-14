// Package envio leva o pacote de evidência para fora do equipamento: por
// HTTPS, com PUT numa URL pré-assinada (S3, MinIO, Azure Blob, GCS ou um
// servidor da equipe), ou por cópia para uma pasta de rede. Repete a
// tentativa quando a rede cai e confere o que chegou ao destino.
package envio

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Marcador é trocado pelo nome de cada arquivo na URL ou na pasta de destino.
const Marcador = "{arquivo}"

// Opcoes ajusta o envio. O valor zero serve para uso normal.
type Opcoes struct {
	Tentativas   int           // por arquivo; padrão 8
	Espera       time.Duration // antes da 2ª tentativa; dobra a cada falha, até 1 minuto; padrão 2s
	PermitirHTTP bool          // aceita http:// (sem TLS); só para laboratório
	Cliente      *http.Client
	Log          func(formato string, args ...any)
}

// Recibo registra o envio de um arquivo.
type Recibo struct {
	Arquivo     string    `json:"arquivo"`
	Destino     string    `json:"destino"` // sem a assinatura da URL
	Bytes       int64     `json:"bytes"`
	SHA256      string    `json:"sha256"`
	MD5         string    `json:"md5"`
	ETag        string    `json:"etag,omitempty"`
	Conferencia string    `json:"conferencia"`
	Tentativas  int       `json:"tentativas"`
	Inicio      time.Time `json:"inicio_utc"`
	Fim         time.Time `json:"fim_utc"`
}

type erroDefinitivo struct{ error }

func (o *Opcoes) padroes() {
	if o.Tentativas <= 0 {
		o.Tentativas = 8
	}
	if o.Espera <= 0 {
		o.Espera = 2 * time.Second
	}
	if o.Cliente == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.ResponseHeaderTimeout = 5 * time.Minute
		o.Cliente = &http.Client{Transport: t}
	}
	if o.Log == nil {
		o.Log = func(string, ...any) {}
	}
}

// EhURL diz se o destino é um endereço http(s), e não uma pasta.
func EhURL(destino string) bool {
	d := strings.ToLower(destino)
	return strings.HasPrefix(d, "https://") || strings.HasPrefix(d, "http://")
}

// SemSegredo devolve a URL sem a consulta (onde ficam a assinatura e as
// credenciais temporárias), para registros e mensagens.
func SemSegredo(destino string) string {
	if !EhURL(destino) {
		return destino
	}
	u, err := url.Parse(destino)
	if err != nil {
		return "(URL inválida)"
	}
	u.RawQuery, u.Fragment, u.User = "", "", nil
	return u.String()
}

// ArquivosDoPacote lista o pacote e os arquivos que o acompanham (hash,
// assinatura e carimbo do tempo), na ordem em que devem ser enviados.
func ArquivosDoPacote(pacote string) []string {
	out := []string{pacote}
	base := strings.TrimSuffix(pacote, ".age")
	candidatos := []string{pacote + ".sha256"}
	if base != pacote {
		candidatos = append(candidatos, base+".sha256")
	}
	candidatos = append(candidatos, base+".sig", base+".tsr", base+".p7s")
	for _, c := range candidatos {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			out = append(out, c)
		}
	}
	return out
}

func somas(caminho string) (sha, md5hex, md5b64 string, tam int64, err error) {
	f, err := os.Open(caminho)
	if err != nil {
		return "", "", "", 0, err
	}
	defer f.Close()
	h1, h2 := sha256.New(), md5.New()
	tam, err = io.Copy(io.MultiWriter(h1, h2), f)
	m := h2.Sum(nil)
	return hex.EncodeToString(h1.Sum(nil)), hex.EncodeToString(m), base64.StdEncoding.EncodeToString(m), tam, err
}

// Enviar manda os arquivos ao destino. Com URL sem o marcador {arquivo} só é
// possível mandar um arquivo (uma URL pré-assinada vale para um objeto). Os
// recibos dos arquivos já enviados são devolvidos mesmo quando há erro.
func Enviar(ctx context.Context, destino string, arquivos []string, o Opcoes) ([]Recibo, error) {
	o.padroes()
	if len(arquivos) == 0 {
		return nil, errors.New("nenhum arquivo para enviar")
	}
	if EhURL(destino) {
		u, err := url.Parse(strings.ReplaceAll(destino, Marcador, "x"))
		if err != nil || u.Host == "" {
			return nil, errors.New("URL de destino inválida")
		}
		if u.Scheme != "https" && !o.PermitirHTTP {
			return nil, errors.New("o destino usa http://, sem TLS: o pacote e a assinatura da URL trafegariam em claro (use https://)")
		}
		if !strings.Contains(destino, Marcador) && len(arquivos) > 1 {
			return nil, fmt.Errorf("a URL vale para um arquivo só; para mandar os %d arquivos do pacote use uma URL com %s no caminho", len(arquivos), Marcador)
		}
	}
	var recibos []Recibo
	for _, arq := range arquivos {
		r, err := enviarUm(ctx, destino, arq, o)
		if err != nil {
			return recibos, fmt.Errorf("%s: %w", filepath.Base(arq), err)
		}
		recibos = append(recibos, r)
	}
	return recibos, nil
}

func enviarUm(ctx context.Context, destino, arq string, o Opcoes) (Recibo, error) {
	sha, md5hex, md5b64, tam, err := somas(arq)
	if err != nil {
		return Recibo{}, err
	}
	nome := filepath.Base(arq)
	r := Recibo{Arquivo: nome, Bytes: tam, SHA256: sha, MD5: md5hex, Inicio: time.Now().UTC()}
	espera := o.Espera
	for {
		r.Tentativas++
		var erro error
		if EhURL(destino) {
			alvo := strings.ReplaceAll(destino, Marcador, url.PathEscape(nome))
			r.Destino = SemSegredo(alvo)
			r.ETag, r.Conferencia, erro = put(ctx, o.Cliente, alvo, arq, tam, md5hex, md5b64)
		} else {
			pasta := strings.ReplaceAll(destino, Marcador, "")
			r.Destino = filepath.Join(pasta, nome)
			r.Conferencia, erro = copiar(arq, r.Destino, sha)
		}
		if erro == nil {
			r.Fim = time.Now().UTC()
			o.Log("enviado: %s -> %s (%d bytes, %d tentativa(s)); %s", nome, r.Destino, tam, r.Tentativas, r.Conferencia)
			return r, nil
		}
		var def erroDefinitivo
		if errors.As(erro, &def) || r.Tentativas >= o.Tentativas || ctx.Err() != nil {
			return r, fmt.Errorf("envio para %s falhou depois de %d tentativa(s): %w", r.Destino, r.Tentativas, erro)
		}
		o.Log("envio de %s falhou (tentativa %d de %d): %v; nova tentativa em %s", nome, r.Tentativas, o.Tentativas, erro, espera)
		select {
		case <-ctx.Done():
			return r, ctx.Err()
		case <-time.After(espera):
		}
		if espera *= 2; espera > time.Minute {
			espera = time.Minute
		}
	}
}

// put envia o arquivo com PUT. O Content-MD5 faz o próprio servidor recusar
// um corpo que chegou diferente; quando o destino devolve o MD5 como ETag
// (S3 e MinIO), ele é comparado com o do arquivo.
func put(ctx context.Context, c *http.Client, alvo, arq string, tam int64, md5hex, md5b64 string) (etag, conferencia string, err error) {
	f, err := os.Open(arq)
	if err != nil {
		return "", "", erroDefinitivo{err}
	}
	defer f.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, alvo, f)
	if err != nil {
		return "", "", erroDefinitivo{errors.New("URL de destino inválida")}
	}
	req.ContentLength = tam
	if tam == 0 {
		req.Body = http.NoBody
	}
	req.Header.Set("Content-MD5", md5b64)
	req.Header.Set("Content-Type", "application/octet-stream")
	if h := strings.ToLower(req.URL.Host); strings.Contains(h, ".blob.core.") || (req.URL.Query().Get("sig") != "" && req.URL.Query().Get("sv") != "") {
		req.Header.Set("x-ms-blob-type", "BlockBlob") // exigido pelo Azure Blob
	}
	resp, err := c.Do(req)
	if err != nil {
		// A mensagem do net/http traz a URL inteira, com a assinatura: não repassar.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		var dns *net.DNSError
		if errors.As(err, &dns) && dns.IsNotFound {
			return "", "", fmt.Errorf("servidor não encontrado: %s", dns.Name)
		}
		return "", "", fmt.Errorf("falha de rede: %w", err)
	}
	defer resp.Body.Close()
	corpo, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := fmt.Errorf("o destino respondeu %s: %s", resp.Status, strings.Join(strings.Fields(string(corpo)), " "))
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests {
			return "", "", e
		}
		return "", "", erroDefinitivo{e}
	}
	etag = strings.Trim(strings.TrimPrefix(resp.Header.Get("ETag"), "W/"), `"`)
	switch {
	case len(etag) == 32 && strings.EqualFold(etag, md5hex):
		return etag, "o destino devolveu o mesmo MD5 do arquivo (ETag)", nil
	case len(etag) == 32 && ehHex(etag):
		return etag, "", fmt.Errorf("o destino gravou um conteúdo diferente (ETag %s, MD5 do arquivo %s)", etag, md5hex)
	}
	if h := resp.Header.Get("Content-MD5"); h != "" && h != md5b64 {
		return etag, "", fmt.Errorf("o destino gravou um conteúdo diferente (Content-MD5 %s)", h)
	} else if h != "" {
		return etag, "o destino devolveu o mesmo MD5 do arquivo (Content-MD5)", nil
	}
	return etag, "o destino aceitou o arquivo enviado com Content-MD5; não devolveu hash para comparar", nil
}

func ehHex(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil
}

// copiar grava o arquivo na pasta com um nome provisório, relê o que foi
// gravado, compara o SHA-256 e só então dá o nome final.
func copiar(origem, destino, sha string) (string, error) {
	if _, err := os.Stat(destino); err == nil {
		got, _, _, _, err := somas(destino)
		if err == nil && got == sha {
			return "o arquivo já estava no destino, com o mesmo SHA-256", nil
		}
		return "", erroDefinitivo{fmt.Errorf("já existe um arquivo diferente com esse nome no destino")}
	}
	if err := os.MkdirAll(filepath.Dir(destino), 0o750); err != nil {
		return "", err
	}
	in, err := os.Open(origem)
	if err != nil {
		return "", erroDefinitivo{err}
	}
	defer in.Close()
	prov := destino + ".enviando"
	out, err := os.OpenFile(prov, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return "", err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	if e := out.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(prov)
		return "", err
	}
	got, _, _, _, err := somas(prov)
	if err != nil || got != sha {
		os.Remove(prov)
		return "", fmt.Errorf("o arquivo relido do destino não confere com o original")
	}
	if err := os.Rename(prov, destino); err != nil {
		os.Remove(prov)
		return "", err
	}
	return "relido do destino, SHA-256 igual ao do original", nil
}

// GravarRecibo escreve os recibos em <pacote>.envio.json, ao lado do pacote.
func GravarRecibo(pacote string, recibos []Recibo) (string, error) {
	b, err := json.MarshalIndent(map[string]any{"envios": recibos}, "", "  ")
	if err != nil {
		return "", err
	}
	nome := pacote + ".envio.json"
	return nome, os.WriteFile(nome, append(b, '\n'), 0o640)
}
