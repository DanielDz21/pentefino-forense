package collector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

// AbridorVolume abre o volume NTFS do sistema em modo bruto.
type AbridorVolume func() (io.ReaderAt, io.Closer, string, error)

func abridorPadrao() (io.ReaderAt, io.Closer, string, error) {
	if runtime.GOOS != "windows" {
		return nil, nil, "", errors.New("leitura NTFS em modo bruto só no Windows")
	}
	f, err := abrirVolumeSistema()
	if err != nil {
		return nil, nil, "", err
	}
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	return f, f, drive, nil
}

// copyNTFS copia arquivos lidos direto do volume NTFS (inclusive metarquivos e
// streams nomeados), um registro de manifesto por arquivo.
func (r *Runner) copyNTFS(ctx context.Context, a Artifact) {
	abrir := r.AbrirVolume
	if abrir == nil {
		abrir = abridorPadrao
	}
	falha := func(status, msg string) {
		e := r.base(a)
		e.Source = "NTFS " + strings.Join(a.NTFS, ", ")
		e.Status, e.Error = status, msg
		e.Finished = time.Now().UTC()
		r.add(e)
		r.Log.Printf("    %s: %s", status, msg)
	}
	ra, cl, drive, err := abrir()
	if err != nil {
		falha(evidence.StatusIndisponivel, err.Error())
		return
	}
	defer cl.Close()
	v, err := abrirNTFS(ra)
	if err != nil {
		falha(evidence.StatusFalha, err.Error())
		return
	}
	var achados []ArquivoNTFS
	for _, p := range a.NTFS {
		m, err := v.encontrar(expandPercent(p))
		if err != nil {
			falha(evidence.StatusFalha, fmt.Sprintf("%s: %v", p, err))
			continue
		}
		achados = append(achados, m...)
	}
	if len(achados) == 0 {
		falha(evidence.StatusIndisponivel, "nenhum arquivo encontrado")
		return
	}
	ok := 0
	for _, f := range achados {
		if ctx.Err() != nil {
			return
		}
		if r.copiarNTFS(ctx, a, v, drive, f) {
			ok++
		}
	}
	r.Log.Printf("    %d de %d arquivo(s) copiado(s) do volume em modo bruto", ok, len(achados))
}

func (r *Runner) copiarNTFS(ctx context.Context, a Artifact, v *volumeNTFS, drive string, f ArquivoNTFS) bool {
	e := r.base(a)
	e.Source = "NTFS " + drive + f.Caminho
	limite := r.Env.MaxFileSize
	if a.MaxFileSize > 0 {
		limite = a.MaxFileSize
	}
	if limite > 0 && f.tamanho > limite {
		e.Status, e.Size = evidence.StatusIgnorado, f.tamanho
		e.Error = fmt.Sprintf("acima do limite de %d MB", limite>>20)
		r.add(e)
		return false
	}
	if r.semEspaco(f.tamanho) {
		e.Status, e.Size, e.Error = evidence.StatusIgnorado, f.tamanho, r.motivoLimite()
		r.add(e)
		return false
	}
	// C:\$Extend\$UsnJrnl:$J -> arquivos/C/$Extend/$UsnJrnl%3A$J
	rel := path2rel(drive + strings.ReplaceAll(strings.ReplaceAll(f.Caminho, `\`, "/"), ":", "%3A"))
	out, rel, err := r.create(rel)
	if err != nil {
		r.fail(e, err)
		return false
	}
	hw := evidence.NewHashingWriter(out)
	cctx, cancel := context.WithTimeout(ctx, r.timeout(a))
	defer cancel()
	omitido, cpErr := v.copiar(cctx, f, hw, a.SkipLeadingSparse)
	clErr := out.Close()
	if omitido > 0 {
		e.Source += fmt.Sprintf(" (trecho esparso inicial de %d bytes omitido)", omitido)
	}
	e.File, e.SHA256, e.Size = rel, hw.Sum(), hw.Size()
	e.Finished = time.Now().UTC()
	e.Status = evidence.StatusOK
	if cpErr != nil || clErr != nil {
		e.Status = evidence.StatusParcial
		e.Error = joinErr(cpErr, clErr, "")
		if e.Size == 0 {
			e.Status = evidence.StatusFalha
		}
	}
	r.add(e)
	return e.Status == evidence.StatusOK
}
