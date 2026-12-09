package collector

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var tcpStates = map[string]string{
	"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
	"06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
}

// linuxConnections lê /proc/net/{tcp,tcp6,udp,udp6} e associa cada socket ao
// processo dono pelo inode, sem depender de ss/netstat (que podem não existir
// ou ter sido substituídos por um atacante).
func linuxConnections(ctx context.Context, _ Env, w io.Writer) error {
	owners := socketOwners(ctx)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"protocolo", "endereco_local", "porta_local", "endereco_remoto", "porta_remota", "estado", "uid", "inode", "pid", "processo"})
	var firstErr error
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		f, err := os.Open("/proc/net/" + proto)
		if err != nil {
			if os.IsNotExist(err) {
				continue // ex.: IPv6 desativado no kernel
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Scan() // cabeçalho
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) < 10 {
				continue
			}
			lip, lport := parseHexAddr(fl[1])
			rip, rport := parseHexAddr(fl[2])
			state := tcpStates[fl[3]]
			if strings.HasPrefix(proto, "udp") {
				state = map[string]string{"07": "UNCONN", "01": "ESTABLISHED"}[fl[3]]
			}
			inode := fl[9]
			o := owners[inode]
			_ = cw.Write([]string{proto, lip, lport, rip, rport, state, fl[7], inode, o.pid, o.name})
		}
		f.Close()
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return err
	}
	return firstErr
}

type sockOwner struct{ pid, name string }

func socketOwners(ctx context.Context) map[string]sockOwner {
	out := map[string]sockOwner{}
	fds, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	for _, fd := range fds {
		if ctx.Err() != nil {
			break
		}
		l, err := os.Readlink(fd)
		if err != nil || !strings.HasPrefix(l, "socket:[") {
			continue
		}
		inode := strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")
		if _, seen := out[inode]; seen {
			continue
		}
		pid := strings.Split(fd, "/")[2]
		comm, _ := os.ReadFile("/proc/" + pid + "/comm")
		out[inode] = sockOwner{pid: pid, name: strings.TrimSpace(string(comm))}
	}
	return out
}

// parseHexAddr converte "0100007F:0016" em ("127.0.0.1", "22").
// O kernel grava cada palavra de 32 bits na ordem de bytes do host (little-endian).
func parseHexAddr(s string) (string, string) {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return s, ""
	}
	p, _ := strconv.ParseUint(port, 16, 16)
	b, err := hex.DecodeString(host)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return host, fmt.Sprint(p)
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	return net.IP(b).String(), fmt.Sprint(p)
}
