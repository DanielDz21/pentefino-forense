package collector

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/DanielDz21/triagem-forense/internal/evidence"
)

const vssCriarPS = `$r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{Volume=($env:SystemDrive + '\'); Context='ClientAccessible'}
if ($r.ReturnValue -ne 0) { Write-Error "Win32_ShadowCopy.Create retornou $($r.ReturnValue)"; exit 1 }
$s = Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $r.ShadowID }
Write-Output ("{0}|{1}" -f $s.ID, $s.DeviceObject)`

const vssRemoverPS = `Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq '%s' } | Remove-CimInstance`

func runPS(ctx context.Context, script string, timeout time.Duration) (string, error) {
	cmd := ps(script)
	bin, err := resolveBinary(cmd[0])
	if err != nil {
		return "", err
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := exec.CommandContext(cctx, bin, cmd[1:]...)
	c.Env = trustedEnv()
	out, err := c.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// copyShadow cria uma cópia de sombra temporária do volume do sistema, copia
// os arquivos bloqueados (hives de usuário, Amcache, SRUM...) e remove a cópia.
// A criação da cópia de sombra é uma alteração controlada e registrada no log.
func (r *Runner) copyShadow(ctx context.Context, a Artifact) {
	out, err := runPS(ctx, vssCriarPS, 3*time.Minute)
	linha := out
	if i := strings.LastIndex(out, "\n"); i >= 0 {
		linha = strings.TrimSpace(out[i+1:])
	}
	id, dev, ok := strings.Cut(linha, "|")
	if err != nil || !ok || !strings.Contains(dev, "HarddiskVolumeShadowCopy") {
		e := r.base(a)
		e.Status, e.Error = evidence.StatusFalha, "não foi possível criar a cópia de sombra: "+oneLine(out)
		r.Manifest.Add(e)
		r.Log.Printf("    falha: %s", e.Error)
		return
	}
	r.Log.Printf("    cópia de sombra %s criada (%s); será removida ao final", id, dev)
	defer func() {
		if _, err := runPS(context.Background(), fmt.Sprintf(vssRemoverPS, id), 2*time.Minute); err != nil {
			r.Log.Printf("    AVISO: não foi possível remover a cópia de sombra %s: %v", id, err)
		} else {
			r.Log.Printf("    cópia de sombra %s removida", id)
		}
	}()
	drive := strings.TrimSuffix(os.Getenv("SystemDrive"), ":")
	if drive == "" {
		drive = "C"
	}
	raiz := `\\?\GLOBALROOT` + strings.TrimPrefix(dev, `\\?\GLOBALROOT`)
	total, ok2 := 0, 0
	for _, pat := range a.Shadow {
		for _, rel := range globRel(raiz, pat) {
			total++
			destRel := "arquivos/" + drive + "/" + filepath.ToSlash(rel)
			if r.copyOne(a, raiz+`\`+rel, destRel, drive+`:\`+rel+" (via cópia de sombra)") {
				ok2++
			}
		}
	}
	if total == 0 {
		e := r.base(a)
		e.Status, e.Error = evidence.StatusIndisponivel, "nenhum arquivo encontrado na cópia de sombra"
		r.Manifest.Add(e)
	}
	r.Log.Printf("    %d de %d arquivo(s) copiado(s) da cópia de sombra", ok2, total)
}

// globRel expande um padrão com "*" por segmento, devolvendo caminhos relativos à raiz.
// Implementado à mão porque filepath.Glob não lida com caminhos \\?\GLOBALROOT.
func globRel(raiz, padrao string) []string {
	segs := strings.Split(strings.ReplaceAll(padrao, "/", `\`), `\`)
	atuais := []string{""}
	for i, seg := range segs {
		var prox []string
		for _, base := range atuais {
			dir := raiz
			if base != "" {
				dir += `\` + base
			}
			if !strings.ContainsAny(seg, "*?") {
				cand := seg
				if base != "" {
					cand = base + `\` + seg
				}
				if _, err := os.Lstat(raiz + `\` + cand); err == nil {
					prox = append(prox, cand)
				}
				continue
			}
			ents, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range ents {
				if m, _ := filepath.Match(strings.ToLower(seg), strings.ToLower(e.Name())); m {
					if i < len(segs)-1 && !e.IsDir() {
						continue
					}
					cand := e.Name()
					if base != "" {
						cand = base + `\` + e.Name()
					}
					prox = append(prox, cand)
				}
			}
		}
		atuais = prox
	}
	return atuais
}
