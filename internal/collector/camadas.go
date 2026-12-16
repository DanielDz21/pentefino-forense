package collector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Camada gravável de contêiner: no overlayfs, tudo o que o contêiner criou ou
// alterou depois de iniciado fica numa pasta própria (upperdir), separada da
// imagem. Listar essa pasta mostra o que não veio da imagem, em qualquer
// runtime (Docker, containerd, CRI-O, Podman), sem entrar no contêiner.

const (
	maxEntradasPorCamada = 20000
	maxEntradasCamadas   = 200000
	maxHashNaCamada      = 64 << 20
	maxProfundidadeCam   = 24
)

// montagemOverlay é uma montagem overlay lida de /proc/self/mountinfo.
type montagemOverlay struct {
	Ponto, Camada string
}

// entradaDeCamada é uma linha do artefato: a primeira de cada camada é o
// resumo (sem Caminho); as demais, um arquivo cada.
type entradaDeCamada struct {
	Montagem   string `json:"montagem"`
	Camada     string `json:"camada"`
	Caminho    string `json:"caminho,omitempty"`
	Tipo       string `json:"tipo,omitempty"` // arquivo, link, apagado, outro
	Modo       string `json:"modo,omitempty"`
	Bytes      int64  `json:"bytes,omitempty"`
	Modificado string `json:"modificado_utc,omitempty"`
	Executavel bool   `json:"executavel,omitempty"`
	ELF        bool   `json:"elf,omitempty"`
	Script     bool   `json:"script,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	Destino    string `json:"destino,omitempty"`
	Entradas   *int   `json:"entradas,omitempty"`
	Cortada    bool   `json:"cortada,omitempty"`
	Erro       string `json:"erro,omitempty"`
}

// desescaparMountinfo troca as sequências \040 (espaço), \011, \012 e \134.
func desescaparMountinfo(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			n := 0
			ok := true
			for _, c := range s[i+1 : i+4] {
				if c < '0' || c > '7' {
					ok = false
				}
				n = n*8 + int(c-'0')
			}
			if ok && n < 256 {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// lerMontagensOverlay tira do mountinfo as montagens overlay com camada
// gravável. A raiz da própria máquina (sistema rodando de mídia de
// instalação) fica de fora.
func lerMontagensOverlay(r io.Reader) []montagemOverlay {
	var out []montagemOverlay
	visto := map[string]bool{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<16), 4<<20)
	for sc.Scan() {
		antes, depois, ok := strings.Cut(sc.Text(), " - ")
		if !ok {
			continue
		}
		a, d := strings.Fields(antes), strings.Fields(depois)
		if len(a) < 5 || len(d) < 3 || d[0] != "overlay" {
			continue
		}
		ponto := desescaparMountinfo(a[4])
		camada := ""
		for _, op := range strings.Split(d[2], ",") {
			if v, ok := strings.CutPrefix(op, "upperdir="); ok {
				camada = desescaparMountinfo(v)
			}
		}
		if camada == "" || ponto == "/" || visto[camada] {
			continue
		}
		visto[camada] = true
		out = append(out, montagemOverlay{Ponto: ponto, Camada: camada})
	}
	return out
}

// camadasGravaveis é o coletor nativo "camadas_gravaveis".
func camadasGravaveis(ctx context.Context, env Env, w io.Writer) error {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	ms := lerMontagensOverlay(f)
	f.Close()
	return gravarCamadas(ctx, ms, w)
}

func gravarCamadas(ctx context.Context, ms []montagemOverlay, w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	total := 0
	for _, m := range ms {
		if ctx.Err() != nil {
			break
		}
		es, cortada, err := listarCamada(ctx, m, min(maxEntradasPorCamada, maxEntradasCamadas-total))
		n := len(es)
		total += n
		resumo := entradaDeCamada{Montagem: m.Ponto, Camada: m.Camada, Entradas: &n, Cortada: cortada}
		if err != nil {
			resumo.Erro = err.Error()
		}
		if err := enc.Encode(resumo); err != nil {
			return err
		}
		for _, e := range es {
			if err := enc.Encode(e); err != nil {
				return err
			}
		}
	}
	return nil
}

// listarCamada percorre a camada gravável sem seguir links e sem sair dela.
func listarCamada(ctx context.Context, m montagemOverlay, max int) (es []entradaDeCamada, cortada bool, err error) {
	raiz := filepath.Clean(m.Camada)
	err = filepath.WalkDir(raiz, func(p string, d fs.DirEntry, errWalk error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errWalk != nil {
			if p == raiz {
				return errWalk
			}
			return nil // pasta que sumiu ou sem permissão: segue o resto
		}
		if p == raiz {
			return nil
		}
		rel := "/" + filepath.ToSlash(strings.TrimPrefix(p, raiz+string(filepath.Separator)))
		if d.IsDir() {
			if strings.Count(rel, "/") > maxProfundidadeCam {
				cortada = true
				return filepath.SkipDir
			}
			return nil
		}
		if len(es) >= max {
			cortada = true
			return filepath.SkipAll
		}
		info, errInfo := d.Info()
		if errInfo != nil {
			return nil
		}
		e := entradaDeCamada{Montagem: m.Ponto, Camada: m.Camada, Caminho: rel, Modo: info.Mode().Perm().String(),
			Modificado: info.ModTime().UTC().Format(time.RFC3339)}
		switch modo := info.Mode(); {
		case modo.IsRegular():
			e.Tipo, e.Bytes = "arquivo", info.Size()
			e.Executavel = modo.Perm()&0o111 != 0
			e.ELF, e.Script, e.SHA256 = examinarArquivoDaCamada(p, info.Size(), e.Executavel)
		case modo&fs.ModeSymlink != 0:
			e.Tipo = "link"
			e.Destino, _ = os.Readlink(p)
		case modo&fs.ModeCharDevice != 0:
			// no overlayfs, dispositivo de caractere 0:0 marca arquivo da imagem apagado
			e.Tipo = "apagado"
		default:
			e.Tipo = "outro"
		}
		es = append(es, e)
		return nil
	})
	if err == filepath.SkipAll {
		err = nil
	}
	return es, cortada, err
}

// examinarArquivoDaCamada olha o começo do arquivo (ELF ou script) e calcula
// o SHA-256 dos que podem ser executados: os marcados como executáveis e os
// que são ELF ou script mesmo sem a marca.
func examinarArquivoDaCamada(caminho string, tam int64, executavel bool) (elf, script bool, soma string) {
	f, err := os.Open(caminho)
	if err != nil {
		return false, false, ""
	}
	defer f.Close()
	cab := make([]byte, 4)
	n, _ := io.ReadFull(f, cab)
	cab = cab[:n]
	elf = bytes.Equal(cab, []byte("\x7fELF"))
	script = bytes.HasPrefix(cab, []byte("#!"))
	if !(executavel || elf || script) || tam > maxHashNaCamada {
		return elf, script, ""
	}
	h := sha256.New()
	h.Write(cab)
	if _, err := io.Copy(h, f); err != nil {
		return elf, script, ""
	}
	return elf, script, hex.EncodeToString(h.Sum(nil))
}
