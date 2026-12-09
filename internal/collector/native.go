package collector

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DanielDz21/triagem-forense/internal/evidence"
)

// hostInfo registra a identificação básica do equipamento e o relógio local,
// necessária para correlacionar horários dos artefatos (NIST SP 800-86, seção 3.1).
func hostInfo(_ context.Context, _ Env, w io.Writer) error {
	host, _ := os.Hostname()
	now := time.Now()
	zone, offset := now.Zone()
	type iface struct {
		Name  string   `json:"nome"`
		MAC   string   `json:"mac"`
		Flags string   `json:"flags"`
		Addrs []string `json:"enderecos"`
	}
	var ifs []iface
	if list, err := net.Interfaces(); err == nil {
		for _, it := range list {
			x := iface{Name: it.Name, MAC: it.HardwareAddr.String(), Flags: it.Flags.String()}
			if addrs, err := it.Addrs(); err == nil {
				for _, a := range addrs {
					x.Addrs = append(x.Addrs, a.String())
				}
			}
			ifs = append(ifs, x)
		}
	}
	info := map[string]any{
		"hostname":         host,
		"so":               runtime.GOOS,
		"arquitetura":      runtime.GOARCH,
		"relogio_local":    now.Format(time.RFC3339Nano),
		"relogio_utc":      now.UTC().Format(time.RFC3339Nano),
		"fuso":             zone,
		"deslocamento_seg": offset,
		"interfaces":       ifs,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(info)
}

// linuxProcesses lê /proc diretamente (sem depender de ps, que pode estar
// trojanizado) e calcula o SHA-256 do executável de cada processo via
// /proc/<pid>/exe, o que funciona mesmo quando o binário foi apagado do disco.
func linuxProcesses(ctx context.Context, env Env, w io.Writer) error {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"pid", "ppid", "nome", "uid", "inicio_utc", "exe", "exe_apagado", "sha256_exe", "cmdline", "cwd"})
	cache := map[string]string{}
	btime := bootTime()
	var pids []int
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil {
			pids = append(pids, pid)
		}
	}
	sort.Ints(pids)
	for _, pid := range pids {
		if ctx.Err() != nil {
			break
		}
		base := fmt.Sprintf("/proc/%d", pid)
		status := readStatus(base + "/status")
		exe, _ := os.Readlink(base + "/exe")
		deleted := strings.HasSuffix(exe, " (deleted)")
		cwd, _ := os.Readlink(base + "/cwd")
		cmdline, _ := os.ReadFile(base + "/cmdline")
		cmd := strings.TrimSpace(string(bytes.ReplaceAll(cmdline, []byte{0}, []byte{' '})))
		start := ""
		if stat, err := os.ReadFile(base + "/stat"); err == nil {
			// campo 22 (starttime); o nome do processo (campo 2) pode conter espaços
			if i := bytes.LastIndexByte(stat, ')'); i > 0 {
				f := strings.Fields(string(stat[i+1:]))
				if len(f) > 19 {
					if t, err := strconv.ParseInt(f[19], 10, 64); err == nil && btime > 0 {
						// USER_HZ é 100 em praticamente todas as distribuições
						start = time.Unix(btime, 0).Add(time.Duration(t) * 10 * time.Millisecond).UTC().Format(time.RFC3339)
					}
				}
			}
		}
		sum := ""
		if exe != "" {
			key := exe
			if deleted {
				key = fmt.Sprintf("%s#%d", exe, pid)
			}
			if s, ok := cache[key]; ok {
				sum = s
			} else {
				sum = hashLimited(base+"/exe", env.MaxFileSize)
				cache[key] = sum
			}
		}
		_ = cw.Write([]string{strconv.Itoa(pid), status["PPid"], status["Name"], firstField(status["Uid"]),
			start, exe, strconv.FormatBool(deleted), sum, cmd, cwd})
	}
	cw.Flush()
	return cw.Error()
}

func readStatus(path string) map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}

func firstField(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return ""
}

func hashLimited(path string, max int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && max > 0 && st.Size() > max {
		return "acima_do_limite"
	}
	sum, _, err := evidence.HashReader(f)
	if err != nil {
		return ""
	}
	return sum
}

// scanDirs gera um coletor que lista (com hash) arquivos em diretórios
// frequentemente usados para staging de malware, sem copiá-los.
func scanDirs(roots []string, maxDepth int) FuncCollector {
	return func(ctx context.Context, env Env, w io.Writer) error {
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"caminho", "tamanho", "modo", "mtime_utc", "sha256"})
		var expanded []string
		for _, r := range roots {
			m, _ := filepath.Glob(expandEnv(r))
			expanded = append(expanded, m...)
		}
		for _, root := range expanded {
			rootDepth := strings.Count(filepath.Clean(root), string(filepath.Separator))
			_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err != nil {
					return nil
				}
				if d.IsDir() {
					if env.OutDir != "" && sameDir(p, env.OutDir) {
						return filepath.SkipDir
					}
					if strings.Count(filepath.Clean(p), string(filepath.Separator))-rootDepth >= maxDepth {
						return filepath.SkipDir
					}
					return nil
				}
				info, err := d.Info()
				if err != nil {
					return nil
				}
				sum := ""
				if info.Mode().IsRegular() {
					sum = hashLimited(p, env.MaxFileSize)
				}
				_ = cw.Write([]string{p, strconv.FormatInt(info.Size(), 10), info.Mode().String(),
					info.ModTime().UTC().Format(time.RFC3339), sum})
				return nil
			})
		}
		cw.Flush()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return cw.Error()
	}
}

func sameDir(a, b string) bool {
	aa, err1 := filepath.Abs(a)
	bb, err2 := filepath.Abs(b)
	if err1 != nil || err2 != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(aa, bb)
	}
	return aa == bb
}

// bootTime lê o horário de boot (btime) de /proc/stat, em segundos Unix.
func bootTime() int64 {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "btime ") {
			v, _ := strconv.ParseInt(strings.TrimSpace(line[6:]), 10, 64)
			return v
		}
	}
	return 0
}
