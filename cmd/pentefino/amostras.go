package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/DanielDz21/pentefino-forense/internal/analysis"
	"github.com/DanielDz21/pentefino-forense/internal/collector"
	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

// Pacote de amostras (coletar -amostras): cópia dos arquivos que os achados
// de severidade alta ou crítica apontam, para análise de malware. É um
// pacote à parte, sempre cifrado com a chave pública da equipe: o conteúdo é
// possivelmente malicioso e não pode ficar em claro numa pasta comum nem ser
// barrado por antivírus no caminho. O pacote principal não muda.

const (
	maxAmostraBytes = 64 << 20
	maxAmostrasTudo = 512 << 20
)

// amostra é uma linha do manifesto de amostras.
type amostra struct {
	Caminho  string   `json:"caminho"`           // como era na máquina de origem
	Arquivo  string   `json:"arquivo,omitempty"` // dentro do pacote de amostras
	SHA256   string   `json:"sha256,omitempty"`
	Tamanho  int64    `json:"tamanho,omitempty"`
	MtimeUTC string   `json:"mtime_utc,omitempty"`
	Achados  []string `json:"achados"` // regras que apontaram o arquivo
	Status   string   `json:"status"`  // ok | ausente | ignorado | falha
	Motivo   string   `json:"motivo,omitempty"`
}

type manifestoAmostras struct {
	Ferramenta   string    `json:"ferramenta"`
	Caso         string    `json:"caso"`
	Hostname     string    `json:"hostname"`
	Pacote       string    `json:"pacote_da_coleta"`
	SHA256Pacote string    `json:"sha256_do_pacote_da_coleta"`
	GeradoEm     time.Time `json:"gerado_em_utc"`
	Aviso        string    `json:"aviso"`
	Amostras     []amostra `json:"amostras"`
}

// arquivosDosAchados junta, sem repetição, os arquivos apontados pelos achados
// de severidade alta ou crítica que não existiam na linha de base.
func arquivosDosAchados(achados []analysis.Achado) map[string][]string {
	por := map[string][]string{}
	for _, a := range achados {
		if a.Severidade < analysis.Alta || a.NaLinhaBase {
			continue
		}
		for _, p := range a.Arquivos {
			if p != "" && !contemTexto(por[p], a.Regra) {
				por[p] = append(por[p], a.Regra)
			}
		}
	}
	return por
}

func contemTexto(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// coletarAmostras copia os arquivos apontados, grava o manifesto, empacota e
// cifra. Devolve o caminho do pacote cifrado, ou vazio se não havia o que copiar.
func coletarAmostras(r *analysis.Resultado, env collector.Env, pastaColeta, pacote string, rs []age.Recipient, console io.Writer) (string, error) {
	por := arquivosDosAchados(r.Achados)
	var regioes []analysis.RegiaoExtraida
	if r.Memoria != nil {
		regioes = r.Memoria.Regioes
	}
	if len(por) == 0 && len(regioes) == 0 {
		fmt.Fprintln(console, "amostras: nenhum achado de severidade alta ou crítica aponta arquivo a copiar")
		return "", nil
	}
	dir := strings.TrimRight(pastaColeta, `/\`) + "_amostras"
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	man := manifestoAmostras{
		Ferramenta: toolName + " " + version,
		Pacote:     filepath.Base(pacote), GeradoEm: time.Now().UTC(),
		Aviso: "Arquivos possivelmente maliciosos. Não execute; abra só em ambiente isolado de análise.",
	}
	if r.Coleta != nil {
		man.Caso, man.Hostname = r.Coleta.CaseID, r.Coleta.Hostname
	}
	man.SHA256Pacote, _, _ = evidence.HashFile(pacote)

	caminhos := make([]string, 0, len(por))
	for p := range por {
		caminhos = append(caminhos, p)
	}
	sort.Strings(caminhos)
	var total int64
	ok := 0
	for i, p := range caminhos {
		a := amostra{Caminho: p, Achados: por[p]}
		real, err := env.NoDisco(p)
		info, errStat := os.Stat(real)
		switch {
		case err != nil:
			a.Status, a.Motivo = "falha", err.Error()
		case errStat != nil:
			a.Status, a.Motivo = "ausente", "o arquivo não existe mais ou não pôde ser lido: "+errStat.Error()
		case !info.Mode().IsRegular():
			a.Status, a.Motivo = "ignorado", "não é um arquivo comum"
		case info.Size() > maxAmostraBytes:
			a.Status, a.Motivo, a.Tamanho = "ignorado", fmt.Sprintf("acima de %d MB", maxAmostraBytes>>20), info.Size()
		case total+info.Size() > maxAmostrasTudo:
			a.Status, a.Motivo, a.Tamanho = "ignorado", fmt.Sprintf("o pacote de amostras chegou ao limite de %d MB", maxAmostrasTudo>>20), info.Size()
		default:
			// Nome neutro e sem extensão executável: o caminho original fica no manifesto.
			a.Arquivo = fmt.Sprintf("amostras/%03d.bin", i+1)
			a.SHA256, a.Tamanho, err = copiarAmostra(real, filepath.Join(dir, filepath.FromSlash(a.Arquivo)))
			a.MtimeUTC = info.ModTime().UTC().Format(time.RFC3339)
			if err != nil {
				a.Status, a.Motivo, a.Arquivo = "falha", err.Error(), ""
			} else {
				a.Status = "ok"
				total += a.Tamanho
				ok++
			}
		}
		man.Amostras = append(man.Amostras, a)
	}
	// Trechos de memória que a análise tirou da imagem (região injetada, por exemplo).
	for i, reg := range regioes {
		a := amostra{Caminho: reg.Descricao, Achados: []string{reg.Regra}, Tamanho: int64(reg.Bytes), SHA256: reg.SHA256}
		if total+int64(reg.Bytes) > maxAmostrasTudo {
			a.Status, a.Motivo, a.SHA256 = "ignorado", fmt.Sprintf("o pacote de amostras chegou ao limite de %d MB", maxAmostrasTudo>>20), ""
		} else {
			a.Arquivo = fmt.Sprintf("amostras/memoria_%03d.bin", i+1)
			dst := filepath.Join(dir, filepath.FromSlash(a.Arquivo))
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return "", err
			}
			if err := os.WriteFile(dst, reg.Conteudo, 0o600); err != nil {
				a.Status, a.Motivo, a.Arquivo = "falha", err.Error(), ""
			} else {
				a.Status = "ok"
				total += int64(reg.Bytes)
				ok++
			}
		}
		man.Amostras = append(man.Amostras, a)
	}
	b, _ := json.MarshalIndent(man, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "amostras.json"), append(b, '\n'), 0o600); err != nil {
		return "", err
	}
	zipPath, _, err := evidence.Zip(dir)
	if err != nil {
		return "", fmt.Errorf("empacotando as amostras: %w", err)
	}
	cifrado, soma, err := cifrarPacote(zipPath, rs)
	if err != nil {
		return "", fmt.Errorf("cifrando as amostras (a cópia em claro ficou em %s): %w", dir, err)
	}
	// As cópias em claro só saem depois de o pacote cifrado estar gravado e conferido.
	if err := os.Remove(zipPath); err != nil {
		return cifrado, err
	}
	_ = os.Remove(zipPath + ".sha256")
	if err := os.RemoveAll(dir); err != nil {
		return cifrado, err
	}
	fmt.Fprintf(console, "amostras: %d de %d arquivo(s) copiado(s), cifrados em %s\nsha256 do pacote de amostras: %s\nPara abrir, em ambiente isolado: pentefino decifrar -chave <chave privada> %s\n",
		ok, len(caminhos), cifrado, soma, filepath.Base(cifrado))
	return cifrado, nil
}

func copiarAmostra(origem, destino string) (string, int64, error) {
	in, err := os.Open(origem)
	if err != nil {
		return "", 0, err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(destino), 0o700); err != nil {
		return "", 0, err
	}
	// Sem permissão de execução, e limitado mesmo que o arquivo cresça durante a cópia.
	out, err := os.OpenFile(destino, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", 0, err
	}
	hw := evidence.NewHashingWriter(out)
	_, err = io.Copy(hw, io.LimitReader(in, maxAmostraBytes))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return hw.Sum(), hw.Size(), err
}
