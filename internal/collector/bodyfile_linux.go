//go:build linux

package collector

import (
	"io/fs"
	"runtime"
	"syscall"
	"unsafe"
)

// statx devolve a data de criação (btime), que o stat comum não traz. O pacote
// syscall não tem a chamada, então o número vem por arquitetura.
var numStatx = map[string]uintptr{"amd64": 332, "arm64": 291, "386": 383, "arm": 397}[runtime.GOARCH]

type statxHora struct {
	Seg  int64
	Nano uint32
	_    int32
}

type statxDados struct {
	Mascara   uint32
	_         uint32
	_         uint64
	_         [4]uint32 // nlink, uid, gid, mode+pad
	_         uint64    // ino
	_         uint64    // size
	_         uint64    // blocks
	_         uint64    // attributes_mask
	Acesso    statxHora
	Criacao   statxHora
	Mudanca   statxHora
	Alteracao statxHora
	_         [4]uint32 // rdev e dev
	_         [14]uint64
}

const (
	atFdcwd           = -100
	atSymlinkNofollow = 0x100
	statxBtime        = 0x800
)

func criacao(caminho string) int64 {
	if numStatx == 0 {
		return 0
	}
	p, err := syscall.BytePtrFromString(caminho)
	if err != nil {
		return 0
	}
	var st statxDados
	fd := atFdcwd
	_, _, e := syscall.Syscall6(numStatx, uintptr(fd), uintptr(unsafe.Pointer(p)), atSymlinkNofollow, statxBtime, uintptr(unsafe.Pointer(&st)), 0)
	if e != 0 || st.Mascara&statxBtime == 0 || st.Criacao.Seg < 0 {
		return 0
	}
	return st.Criacao.Seg
}

func metaDe(caminho string, info fs.FileInfo) metaArquivo {
	m := metaArquivo{mtime: info.ModTime().Unix()}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		m.inode, m.uid, m.gid = uint64(st.Ino), st.Uid, st.Gid
		m.atime, m.mtime, m.ctime = int64(st.Atim.Sec), int64(st.Mtim.Sec), int64(st.Ctim.Sec)
	}
	m.crtime = criacao(caminho)
	return m
}

func dispositivo(caminho string) (uint64, bool) {
	var st syscall.Stat_t
	if err := syscall.Lstat(caminho, &st); err != nil {
		return 0, false
	}
	return uint64(st.Dev), true
}
