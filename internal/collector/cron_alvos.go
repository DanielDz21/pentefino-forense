package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/cron"
	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

// limiteConteudoCron é o maior script cujo texto entra na coleta. Acima
// disso ficam só os metadados e o hash.
const limiteConteudoCron = 256 << 10

// AlvoCron descreve um arquivo executado por um agendamento do cron. É uma
// linha do arquivo persistencia/cron_alvos.jsonl.
type AlvoCron struct {
	Caminho    string   `json:"caminho"`
	CitadoEm   []string `json:"citado_em"`
	Estado     string   `json:"estado"` // arquivo, ausente, pasta, outro
	Destino    string   `json:"destino,omitempty"`
	Modo       string   `json:"modo,omitempty"`
	Tamanho    int64    `json:"tamanho,omitempty"`
	MtimeUTC   string   `json:"mtime_utc,omitempty"`
	SHA256     string   `json:"sha256,omitempty"`
	Texto      bool     `json:"texto"`
	Conteudo   string   `json:"conteudo,omitempty"`
	Observacao string   `json:"observacao,omitempty"`
}

// alvosCron gera o coletor que lê as tabelas de agendamento indicadas e
// registra cada arquivo que elas executam: metadados, hash e, quando é um
// script de texto, o conteúdo. Sem isso, um cron que chama um script de nome
// inocente esconde o que de fato roda.
func alvosCron(globs []string) FuncCollector {
	return func(ctx context.Context, env Env, w io.Writer) error {
		passwd, _ := env.NoDisco("/etc/passwd")
		casas := casasDosUsuarios(passwd)
		citados := map[string][]string{}
		var ordem []string
		for _, g := range globs {
			reais, tabelas := env.Globs([]string{g})
			sort.Sort(paresOrdenados{tabelas, reais})
			for i, tab := range tabelas {
				formato, ok := cron.FormatoDe(filepath.ToSlash(tab))
				if !ok {
					continue
				}
				dados, err := lerLimitado(reais[i], 4<<20)
				if err != nil {
					continue
				}
				for _, linha := range strings.Split(string(dados), "\n") {
					l, ok := cron.Interpretar(linha, formato)
					if !ok {
						continue
					}
					usuario := l.Usuario
					if formato == cron.DeUsuario {
						usuario = filepath.Base(tab)
					}
					for _, alvo := range cron.Alvos(l.Comando) {
						alvo = resolverCasa(alvo, casas[usuario])
						if alvo == "" {
							continue
						}
						if _, visto := citados[alvo]; !visto {
							ordem = append(ordem, alvo)
						}
						if !contem(citados[alvo], tab) {
							citados[alvo] = append(citados[alvo], tab)
						}
					}
				}
			}
		}
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		for _, alvo := range ordem {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			real, err := env.NoDisco(alvo)
			if err != nil {
				real = ""
			}
			if err := enc.Encode(descreverAlvoCron(alvo, real, env.EmDisco(), citados[alvo], env.MaxFileSize)); err != nil {
				return err
			}
		}
		return nil
	}
}

// descreverAlvoCron examina o arquivo. "real" é onde ele está para leitura: o
// próprio caminho na máquina viva, ou o caminho dentro do disco montado (já
// com os links resolvidos lá dentro).
func descreverAlvoCron(caminho, real string, emDisco bool, citadoEm []string, maxHash int64) AlvoCron {
	a := AlvoCron{Caminho: caminho, CitadoEm: citadoEm}
	if real == "" {
		a.Estado, a.Observacao = "ausente", "caminho não resolvido"
		return a
	}
	if !emDisco {
		if alvo, err := filepath.EvalSymlinks(caminho); err == nil && alvo != caminho {
			a.Destino, real = alvo, alvo
		}
	}
	info, err := os.Stat(real)
	switch {
	case err != nil:
		a.Estado = "ausente"
		a.Observacao = err.Error()
		return a
	case info.IsDir():
		a.Estado = "pasta"
		return a
	case !info.Mode().IsRegular():
		a.Estado = "outro"
		a.Modo = info.Mode().String()
		return a
	}
	a.Estado = "arquivo"
	a.Modo = info.Mode().String()
	a.Tamanho = info.Size()
	a.MtimeUTC = info.ModTime().UTC().Format(time.RFC3339)
	a.SHA256 = hashLimited(real, maxHash)
	if info.Size() > limiteConteudoCron {
		a.Observacao = fmt.Sprintf("conteúdo não copiado: acima de %d KiB", limiteConteudoCron>>10)
		// Ainda assim, diz se parece texto pelo começo do arquivo.
		if ini, err := lerLimitado(real, 8<<10); err == nil {
			a.Texto = pareceTexto(ini)
		}
		return a
	}
	dados, err := lerLimitado(real, limiteConteudoCron)
	if err != nil {
		a.Observacao = "conteúdo não lido: " + err.Error()
		return a
	}
	// O hash vale para o que foi lido aqui, mesmo que o arquivo mude depois.
	if sum, _, err := evidence.HashReader(bytes.NewReader(dados)); err == nil && int64(len(dados)) == info.Size() {
		a.SHA256 = sum
	}
	if a.Texto = pareceTexto(dados); a.Texto {
		a.Conteudo = string(dados)
	}
	return a
}

// pareceTexto recusa conteúdo com byte nulo ou que não seja UTF-8, como os
// executáveis compilados.
func pareceTexto(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	if bytes.IndexByte(b, 0) >= 0 {
		return false
	}
	// Um corte no meio de um caractere, no limite da leitura, não conta.
	for i := 0; i < 4 && len(b) > 0 && !utf8.Valid(b); i++ {
		b = b[:len(b)-1]
	}
	return utf8.Valid(b)
}

func lerLimitado(caminho string, max int64) ([]byte, error) {
	f, err := os.Open(caminho)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

// casasDosUsuarios lê do passwd a pasta pessoal de cada conta.
func casasDosUsuarios(passwd string) map[string]string {
	casas := map[string]string{}
	dados, err := lerLimitado(passwd, 4<<20)
	if err != nil {
		return casas
	}
	for _, l := range strings.Split(string(dados), "\n") {
		if f := strings.Split(l, ":"); len(f) >= 7 {
			casas[f[0]] = f[5]
		}
	}
	return casas
}

// resolverCasa troca "~/" e "$HOME/" pela pasta pessoal do dono do
// agendamento. Sem saber a pasta, devolve vazio.
func resolverCasa(alvo, casa string) string {
	for _, p := range []string{"~/", "$HOME/", "${HOME}/"} {
		if strings.HasPrefix(alvo, p) {
			if casa == "" {
				return ""
			}
			return filepath.Join(casa, alvo[len(p):])
		}
	}
	return alvo
}

func contem(lista []string, s string) bool {
	for _, x := range lista {
		if x == s {
			return true
		}
	}
	return false
}

// paresOrdenados ordena duas listas paralelas pela primeira.
type paresOrdenados struct{ chaves, valores []string }

func (p paresOrdenados) Len() int           { return len(p.chaves) }
func (p paresOrdenados) Less(i, j int) bool { return p.chaves[i] < p.chaves[j] }
func (p paresOrdenados) Swap(i, j int) {
	p.chaves[i], p.chaves[j] = p.chaves[j], p.chaves[i]
	p.valores[i], p.valores[j] = p.valores[j], p.valores[i]
}
