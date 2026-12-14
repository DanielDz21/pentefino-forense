package analysis

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/reputacao"
)

// Hashes conhecidos: lista local de arquivos bons (imagem padrão da equipe) e
// consulta opcional a um serviço de reputação. Os hashes de um achado são os
// SHA-256 que aparecem nas evidências dele.

// ResumoReputacao registra, no relatório, o que foi perguntado e a quem: a
// consulta revela a terceiros que aqueles hashes foram vistos.
type ResumoReputacao struct {
	Fonte       string               `json:"fonte"`
	Consultados int                  `json:"consultados_no_servico"`
	DoCache     int                  `json:"respondidos_pelo_cache"`
	Pulados     int                  `json:"nao_consultados"`
	Maliciosos  int                  `json:"maliciosos"`
	Respostas   []reputacao.Resposta `json:"respostas,omitempty"`
}

// preencherHashes tira os SHA-256 das evidências de cada achado.
func preencherHashes(as []Achado) {
	for i := range as {
		a := &as[i]
		vistos := map[string]bool{}
		for _, h := range a.Hashes {
			vistos[h] = true
		}
		for _, ev := range a.Evidencias {
			for _, h := range reTokenHash.FindAllString(ev.Trecho, -1) {
				if h = strings.ToLower(h); len(h) == 64 && !vistos[h] {
					vistos[h] = true
					a.Hashes = append(a.Hashes, h)
				}
			}
		}
	}
}

// aplicarHashesBons rebaixa em um nível o achado cujos arquivos são todos
// conhecidos da equipe. Nunca apaga e nunca desce abaixo de baixa: arquivo
// legítimo também é usado em ataque (um cron novo que chama um binário do
// sistema continua sendo um cron novo).
func aplicarHashesBons(as []Achado, bons map[string]bool) int {
	n := 0
	for i := range as {
		a := &as[i]
		if len(a.Hashes) == 0 || strings.HasPrefix(a.Regra, "ioc.") {
			continue
		}
		todos := true
		for _, h := range a.Hashes {
			if !bons[h] {
				todos = false
				break
			}
		}
		if !todos {
			continue
		}
		n++
		a.Conhecido = true
		if a.Severidade > Baixa {
			a.Severidade--
		}
		a.Explicacao += " Os arquivos deste achado constam na lista de hashes conhecidos da equipe, por isso a prioridade foi reduzida em um nível."
	}
	return n
}

// aplicarReputacao consulta os hashes dos achados, dos mais graves para os
// menos, e anota a resposta. Arquivo malicioso sobe o achado para crítica.
func aplicarReputacao(ctx context.Context, as []Achado, f reputacao.Fonte, cache *reputacao.Cache, limite int, intervalo time.Duration) (*ResumoReputacao, []string) {
	ordem := make([]int, len(as))
	for i := range ordem {
		ordem[i] = i
	}
	sort.SliceStable(ordem, func(i, j int) bool { return as[ordem[i]].Severidade > as[ordem[j]].Severidade })
	var hashes []string
	for _, i := range ordem {
		if !as[i].Conhecido { // o que a equipe já conhece não é perguntado a terceiros
			hashes = append(hashes, as[i].Hashes...)
		}
	}
	res := reputacao.ConsultarTodos(ctx, f, hashes, cache, limite, intervalo)
	por := map[string]reputacao.Resposta{}
	resumo := &ResumoReputacao{Fonte: res.Fonte, Consultados: res.Consultados, DoCache: res.DoCache, Pulados: res.Pulados}
	for _, r := range res.Respostas {
		por[r.Hash] = r
		if r.Encontrado {
			resumo.Respostas = append(resumo.Respostas, r)
		}
		if r.Malicioso {
			resumo.Maliciosos++
		}
	}
	for i := range as {
		a := &as[i]
		for _, h := range a.Hashes {
			r, ok := por[h]
			if !ok || !r.Encontrado {
				continue
			}
			a.Explicacao += fmt.Sprintf(" Reputação (%s): o arquivo %s… é %s.", r.Fonte, h[:16], r.Resumo)
			if r.Malicioso {
				a.Malicioso = true
				a.Severidade = Critica
			}
		}
	}
	return resumo, res.Avisos
}

// HashesDaColeta lista os SHA-256 de uma coleta: os arquivos copiados e os
// hashes que as listagens trazem (processos, temporários, alvos do cron). É a
// base de "pentefino hashes -de", para gerar a lista de conhecidos a partir da
// coleta de uma máquina limpa.
func HashesDaColeta(caminho string) ([]string, error) {
	c, err := Abrir(caminho)
	if err != nil {
		return nil, err
	}
	defer c.Fechar()
	vistos := map[string]bool{}
	for _, e := range c.Manifest.Entries {
		f := strings.ToLower(e.File)
		if f == "" || e.Status != "ok" {
			continue
		}
		if strings.HasPrefix(f, "arquivos/") && !strings.HasSuffix(f, ".csv") && !strings.HasSuffix(f, ".txt") && !strings.HasSuffix(f, ".jsonl") {
			if reputacao.EhSHA256(e.SHA256) {
				vistos[strings.ToLower(e.SHA256)] = true
			}
			continue
		}
		if e.Size > 64<<20 || !(strings.HasSuffix(f, ".csv") || strings.HasSuffix(f, ".txt") || strings.HasSuffix(f, ".jsonl")) {
			continue
		}
		for _, l := range c.Linhas(e.File) {
			for _, h := range reTokenHash.FindAllString(l, -1) {
				if len(h) == 64 {
					vistos[strings.ToLower(h)] = true
				}
			}
		}
	}
	out := make([]string, 0, len(vistos))
	for h := range vistos {
		out = append(out, h)
	}
	sort.Strings(out)
	return out, nil
}
