package collector

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// metaArquivo são os campos de uma linha de bodyfile que dependem do sistema.
type metaArquivo struct {
	inode                       uint64
	uid, gid                    uint32
	atime, mtime, ctime, crtime int64
}

// bodyfile gera um coletor que lista os metadados dos arquivos das pastas
// no formato "body" 3.x do Sleuth Kit, que o mactime transforma em linha do
// tempo de sistema de arquivos:
//
//	MD5|nome|inode|modo|UID|GID|tamanho|atime|mtime|ctime|crtime
//
// O conteúdo não é lido (MD5 fica 0), para não alterar o horário de acesso.
// Não desce em outros sistemas de arquivos montados dentro das pastas.
func bodyfile(raizes []string, profundidade int) FuncCollector {
	return func(ctx context.Context, env Env, w io.Writer) error {
		bw := bufio.NewWriterSize(w, 1<<16)
		expandidas, origens := env.Globs(raizes)
		vistos := map[string]bool{}
		for i, raiz := range expandidas {
			// /bin, /sbin e /lib costumam ser atalhos para /usr: lista o destino uma vez só.
			// No disco montado o caminho já vem resolvido dentro dele; seguir os links
			// pelo sistema levaria à máquina do analista.
			real, err := raiz, error(nil)
			origem := origens[i]
			if !env.EmDisco() {
				real, err = filepath.EvalSymlinks(raiz)
				origem = real
			}
			if err != nil || vistos[real] {
				continue
			}
			vistos[real] = true
			disp, okDisp := dispositivo(real)
			base := strings.Count(filepath.Clean(real), string(filepath.Separator))
			_ = filepath.WalkDir(real, func(p string, d fs.DirEntry, err error) error {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err != nil {
					return nil
				}
				if d.IsDir() && p != real {
					if env.OutDir != "" && sameDir(p, env.OutDir) {
						return filepath.SkipDir
					}
					if dv, ok := dispositivo(p); okDisp && ok && dv != disp {
						return filepath.SkipDir
					}
				}
				info, err := os.Lstat(p)
				if err != nil {
					return nil
				}
				m := metaDe(p, info)
				nome := strings.NewReplacer("|", "%7C", "\n", "%0A", "\r", "%0D").Replace(env.mostrar(real, origem, p))
				if info.Mode()&fs.ModeSymlink != 0 {
					if alvo, err := os.Readlink(p); err == nil {
						nome += " -> " + strings.NewReplacer("|", "%7C", "\n", "%0A", "\r", "%0D").Replace(alvo)
					}
				}
				fmt.Fprintf(bw, "0|%s|%d|%s|%d|%d|%d|%d|%d|%d|%d\n", nome, m.inode, modoBody(info.Mode()), m.uid, m.gid, info.Size(),
					m.atime, m.mtime, m.ctime, m.crtime)
				if d.IsDir() && strings.Count(filepath.Clean(p), string(filepath.Separator))-base >= profundidade {
					return filepath.SkipDir
				}
				return nil
			})
		}
		if err := bw.Flush(); err != nil {
			return err
		}
		return ctx.Err()
	}
}

// modoBody escreve o modo como o Sleuth Kit: "d/drwxr-xr-x", "r/rwsr-xr-x".
func modoBody(m fs.FileMode) string {
	t := byte('r')
	switch {
	case m&fs.ModeDir != 0:
		t = 'd'
	case m&fs.ModeSymlink != 0:
		t = 'l'
	case m&fs.ModeCharDevice != 0:
		t = 'c'
	case m&fs.ModeDevice != 0:
		t = 'b'
	case m&fs.ModeNamedPipe != 0:
		t = 'p'
	case m&fs.ModeSocket != 0:
		t = 'h'
	}
	b := []byte("rwxrwxrwx")
	for i := range b {
		if m&(1<<uint(8-i)) == 0 {
			b[i] = '-'
		}
	}
	especial := func(i int, bit fs.FileMode, com, sem byte) {
		if m&bit != 0 {
			if b[i] == 'x' {
				b[i] = com
			} else {
				b[i] = sem
			}
		}
	}
	especial(2, fs.ModeSetuid, 's', 'S')
	especial(5, fs.ModeSetgid, 's', 'S')
	especial(8, fs.ModeSticky, 't', 'T')
	return string(t) + "/" + string(t) + string(b)
}
