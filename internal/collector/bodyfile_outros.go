//go:build !linux

package collector

import "io/fs"

func metaDe(_ string, info fs.FileInfo) metaArquivo {
	t := info.ModTime().Unix()
	return metaArquivo{atime: t, mtime: t, ctime: t}
}

func dispositivo(string) (uint64, bool) { return 0, false }
