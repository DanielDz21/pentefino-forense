package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/auditd"
	"github.com/DanielDz21/pentefino-forense/internal/artefatos/ese"
	"github.com/DanielDz21/pentefino-forense/internal/artefatos/evtx"
	"github.com/DanielDz21/pentefino-forense/internal/artefatos/jumplist"
	"github.com/DanielDz21/pentefino-forense/internal/artefatos/lnk"
	"github.com/DanielDz21/pentefino-forense/internal/artefatos/mft"
	"github.com/DanielDz21/pentefino-forense/internal/artefatos/prefetch"
	"github.com/DanielDz21/pentefino-forense/internal/artefatos/registro"
	"github.com/DanielDz21/pentefino-forense/internal/artefatos/sqlite"
	"github.com/DanielDz21/pentefino-forense/internal/artefatos/srum"
	"github.com/DanielDz21/pentefino-forense/internal/artefatos/usn"
	"github.com/DanielDz21/pentefino-forense/internal/artefatos/utmp"
	"github.com/DanielDz21/pentefino-forense/internal/sigma"
)

// cmdInterpretar lê artefatos avulsos (EVTX, Prefetch, hives) e escreve um
// objeto JSON por linha, para uso em outras ferramentas ou para conferência.
func cmdInterpretar(args []string) error {
	fs := flag.NewFlagSet("interpretar", flag.ExitOnError)
	tipo := fs.String("tipo", "auto", "auto, evtx, prefetch, usn, mft, srum, ese, lnk, jumplist, sqlite, utmp, auditd, amcache, shimcache, bam, servicos, usb, userassist, autoexec")
	aplicarSigma := fs.Bool("sigma", false, "para EVTX: escreve só os eventos que disparam regras Sigma, com a regra")
	saida := fs.String("saida", "", "arquivo de saída (padrão: tela)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "uso: pentefino interpretar [opções] <arquivo>...\n\nLê .evtx, .pf, hives do registro (SYSTEM, SOFTWARE, NTUSER.DAT, Amcache.hve; os .LOG1/.LOG2 ao lado são aplicados), o diário USN ($UsnJrnl:$J), a $MFT, o SRUM (SRUDB.dat) e outros bancos ESE, atalhos .lnk, Jump Lists, bancos SQLite (histórico de navegadores; o -wal ao lado é aplicado), wtmp/btmp/utmp e o log do auditd, e escreve JSON, um objeto por linha.")
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)
	if fs.NArg() == 0 {
		fs.Usage()
		return errors.New("informe ao menos um arquivo")
	}
	var w io.Writer = os.Stdout
	if *saida != "" {
		f, err := os.Create(*saida)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	bw := bufio.NewWriterSize(w, 1<<20)
	defer bw.Flush()
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	escrever := func(artefato, arq string, v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		// UseNumber: sem ele, inteiros acima de 2^53 (FILETIME, LUID) passariam
		// por float64 e perderiam os últimos dígitos.
		var m map[string]any
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		if err := dec.Decode(&m); err != nil {
			return err
		}
		m["artefato"], m["arquivo_origem"] = artefato, arq
		return enc.Encode(m)
	}
	var conj *sigma.Conjunto
	if *aplicarSigma {
		var err error
		if conj, err = sigma.Embutido(); err != nil {
			return err
		}
	}
	for _, arq := range fs.Args() {
		cab := make([]byte, 16)
		if f, err := os.Open(arq); err == nil {
			io.ReadFull(f, cab)
			f.Close()
		} else {
			return err
		}
		t := *tipo
		if t == "auto" {
			switch {
			case string(cab[:8]) == "ElfFile\x00":
				t = "evtx"
			case string(cab[:3]) == "MAM" || string(cab[4:8]) == "SCCA":
				t = "prefetch"
			case string(cab[:4]) == "regf":
				t = "hive"
			case string(cab[:4]) == "FILE":
				t = "mft"
			case string(cab[4:8]) == "\xef\xcd\xab\x89":
				t = "ese"
				if strings.EqualFold(filepath.Base(arq), "SRUDB.dat") {
					t = "srum"
				}
			case string(cab[:8]) == string(lnk.Assinatura[:8]):
				t = "lnk"
			case string(cab[:8]) == "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" || strings.HasSuffix(strings.ToLower(arq), "destinations-ms"):
				t = "jumplist"
			case string(cab) == "SQLite format 3\x00":
				t = "sqlite"
			case string(cab[:5]) == "type=":
				t = "auditd"
			case strings.HasPrefix(filepath.Base(arq), "wtmp") || strings.HasPrefix(filepath.Base(arq), "btmp") || filepath.Base(arq) == "utmp":
				t = "utmp"
			case strings.Contains(arq, "UsnJrnl") || strings.HasSuffix(filepath.Base(arq), "$J"):
				t = "usn"
			default:
				return fmt.Errorf("%s: tipo não reconhecido (use -tipo)", arq)
			}
		}
		switch t {
		case "evtx":
			st, err := evtx.LerArquivo(arq, func(e evtx.Evento) error {
				if conj == nil {
					return escrever("evtx", arq, e)
				}
				var err error
				conj.Avaliar(sigma.DeEvento(&e), func(r *sigma.Regra) {
					if err == nil {
						err = escrever("sigma", arq, map[string]any{"evento": e, "regra": r.Titulo, "regra_id": r.ID,
							"nivel": r.Nivel, "autor": r.Autor, "arquivo_regra": r.Arquivo, "tecnicas": r.Tecnicas()})
					}
				})
				return err
			})
			fmt.Fprintf(os.Stderr, "%s: %d registros, %d com erro, %d blocos inválidos\n", arq, st.Registros, st.RegistrosComErro, st.ChunksInvalidos)
			if err != nil {
				return err
			}
		case "prefetch":
			b, err := os.ReadFile(arq)
			if err != nil {
				return err
			}
			p, err := prefetch.Ler(b)
			if err != nil {
				return fmt.Errorf("%s: %w", arq, err)
			}
			if err := escrever("prefetch", arq, struct {
				*prefetch.Prefetch
				Caminho string `json:"caminho"`
			}{p, p.Caminho()}); err != nil {
				return err
			}
		case "sqlite":
			f, err := os.Open(arq)
			if err != nil {
				return err
			}
			info, _ := f.Stat()
			wal, _ := os.ReadFile(arq + "-wal")
			b, err := sqlite.Abrir(f, info.Size(), wal)
			if err != nil {
				f.Close()
				return fmt.Errorf("%s: %w", arq, err)
			}
			total := 0
			for _, tab := range b.Tabelas() {
				nome := tab.Nome
				err := b.Linhas(nome, func(rowid int64, linha map[string]any) error {
					total++
					return escrever("sqlite", arq, map[string]any{"tabela": nome, "rowid": rowid, "linha": linha})
				})
				if err != nil {
					fmt.Fprintf(os.Stderr, "%s: tabela %s: %v\n", arq, nome, err)
				}
			}
			f.Close()
			fmt.Fprintf(os.Stderr, "%s: %d tabela(s), %d linha(s), %d quadro(s) do -wal aplicados\n", arq, len(b.Tabelas()), total, b.QuadrosWAL)
		case "utmp":
			f, err := os.Open(arq)
			if err != nil {
				return err
			}
			n, err := utmp.Ler(f, func(r utmp.Registro) error { return escrever("utmp", arq, r) })
			f.Close()
			fmt.Fprintf(os.Stderr, "%s: %d registro(s)\n", arq, n)
			if err != nil {
				return err
			}
		case "auditd":
			f, err := os.Open(arq)
			if err != nil {
				return err
			}
			n, ign, err := auditd.Ler(f, func(e auditd.Evento) error {
				return escrever("auditd", arq, struct {
					auditd.Evento
					Tipos   []string `json:"tipos"`
					Comando string   `json:"comando,omitempty"`
				}{e, e.Tipos(), e.LinhaDeComando()})
			})
			f.Close()
			fmt.Fprintf(os.Stderr, "%s: %d evento(s), %d linha(s) ignorada(s)\n", arq, n, ign)
			if err != nil {
				return err
			}
		case "usn":
			f, err := os.Open(arq)
			if err != nil {
				return err
			}
			st, err := usn.Ler(f, func(r usn.Registro) error {
				return escrever("usn", arq, struct {
					usn.Registro
					Motivos string `json:"motivos"`
				}{r, r.Motivos()})
			})
			f.Close()
			fmt.Fprintf(os.Stderr, "%s: %d registros, %d V4 ignorados, %d posições inválidas\n", arq, st.Registros, st.V4, st.Invalidos)
			if err != nil {
				return err
			}
		case "srum":
			f, err := os.Open(arq)
			if err != nil {
				return err
			}
			st, err := f.Stat()
			if err != nil {
				f.Close()
				return err
			}
			d, err := srum.Ler(f, st.Size())
			f.Close()
			if d != nil {
				for _, x := range d.Rede {
					if e := escrever("srum_rede", arq, x); e != nil {
						return e
					}
				}
				for _, x := range d.Aplicativos {
					if e := escrever("srum_aplicativo", arq, x); e != nil {
						return e
					}
				}
				sujo := ""
				if d.Sujo {
					sujo = "; o banco não estava fechado, as amostras mais recentes podem faltar"
				}
				fmt.Fprintf(os.Stderr, "%s: %d amostras de rede, %d de aplicativo, %d identificadores%s\n", arq, len(d.Rede), len(d.Aplicativos), d.Identificadores, sujo)
			}
			if err != nil {
				return err
			}
		case "ese":
			f, err := os.Open(arq)
			if err != nil {
				return err
			}
			st, err := f.Stat()
			if err != nil {
				f.Close()
				return err
			}
			b, err := ese.Abrir(f, st.Size())
			if err != nil {
				f.Close()
				return err
			}
			for _, nome := range b.Tabelas() {
				tb, _ := b.Tabela(nome)
				n := 0
				err := tb.Percorrer(func(r ese.Registro) error {
					n++
					linha := map[string]any{"tabela": nome}
					for _, c := range tb.Colunas {
						v, ok := r.Valor(c.Nome)
						if !ok {
							continue
						}
						if x, ok := r.Inteiro(c.Nome); ok {
							linha[c.Nome] = x
						} else if x, ok := r.Data(c.Nome); ok && c.Tipo == ese.TipoData {
							linha[c.Nome] = x
						} else if c.Tipo == ese.TipoTexto || c.Tipo == ese.TipoTextoLongo {
							linha[c.Nome], _ = r.Texto(c.Nome)
						} else {
							linha[c.Nome] = hex.EncodeToString(v.Dados)
						}
					}
					return escrever("ese", arq, linha)
				})
				fmt.Fprintf(os.Stderr, "%s: tabela %s, %d registros\n", arq, nome, n)
				if err != nil {
					f.Close()
					return err
				}
			}
			f.Close()
		case "mft":
			f, err := os.Open(arq)
			if err != nil {
				return err
			}
			n := 0
			err = mft.Percorrer(f, func(r mft.Registro) error {
				n++
				return escrever("mft", arq, struct {
					Entrada         uint64    `json:"entrada"`
					Sequencia       uint16    `json:"sequencia"`
					Pai             uint64    `json:"entrada_pai"`
					Nome            string    `json:"nome"`
					Diretorio       bool      `json:"diretorio"`
					EmUso           bool      `json:"em_uso"`
					Extensao        bool      `json:"nome_em_registro_de_extensao,omitempty"`
					Tamanho         uint64    `json:"tamanho"`
					Criacao         time.Time `json:"criacao_utc"`
					Modificacao     time.Time `json:"modificacao_utc"`
					CriacaoNome     time.Time `json:"criacao_nome_utc"`
					ModificacaoNome time.Time `json:"modificacao_nome_utc"`
				}{r.Entrada, r.Sequencia, r.Pai, r.Nome, r.Diretorio, r.EmUso, r.Extensao, r.Tamanho, r.Criacao, r.Modificacao, r.CriacaoNome, r.ModificacaoNome})
			})
			f.Close()
			fmt.Fprintf(os.Stderr, "%s: %d registros com nome\n", arq, n)
			if err != nil {
				return err
			}
		case "lnk":
			b, err := os.ReadFile(arq)
			if err != nil {
				return err
			}
			a, err := lnk.Ler(b)
			if err != nil {
				return fmt.Errorf("%s: %w", arq, err)
			}
			if err := escrever("lnk", arq, struct {
				*lnk.Atalho
				Destino string `json:"destino"`
			}{a, a.Destino()}); err != nil {
				return err
			}
		case "jumplist":
			b, err := os.ReadFile(arq)
			if err != nil {
				return err
			}
			app := jumplist.Aplicativo(arq)
			if strings.HasSuffix(strings.ToLower(arq), ".customdestinations-ms") {
				as, err := jumplist.LerPersonalizada(b)
				if err != nil {
					return fmt.Errorf("%s: %w", arq, err)
				}
				for _, a := range as {
					if err := escrever("jumplist_personalizada", arq, struct {
						*lnk.Atalho
						Destino    string `json:"destino"`
						Aplicativo string `json:"aplicativo,omitempty"`
					}{a, a.Destino(), app}); err != nil {
						return err
					}
				}
				continue
			}
			j, err := jumplist.LerAutomatica(b)
			if err != nil {
				return fmt.Errorf("%s: %w", arq, err)
			}
			for _, it := range j.Itens {
				if err := escrever("jumplist", arq, struct {
					jumplist.Item
					Aplicativo string `json:"aplicativo,omitempty"`
					Versao     uint32 `json:"versao_destlist"`
				}{it, app, j.Versao}); err != nil {
					return err
				}
			}
		default:
			if err := interpretarHive(arq, t, escrever); err != nil {
				return err
			}
		}
	}
	return nil
}

func interpretarHive(arq, tipo string, escrever func(string, string, any) error) error {
	b, err := os.ReadFile(arq)
	if err != nil {
		return err
	}
	var logs [][]byte
	for _, suf := range []string{".LOG1", ".LOG2", ".log1", ".log2"} {
		if l, err := os.ReadFile(arq + suf); err == nil {
			logs = append(logs, l)
		}
	}
	h, err := registro.Abrir(b, logs...)
	if err != nil {
		return fmt.Errorf("%s: %w", arq, err)
	}
	if h.Sujo {
		fmt.Fprintf(os.Stderr, "%s: hive sujo, %d entrada(s) de log aplicada(s)\n", arq, h.LogsUsados)
	}
	existe := func(c string) bool { _, err := h.Chave(c); return err == nil }
	quer := func(t string) bool { return tipo == t || tipo == "hive" }
	emitir := func(artefato string, lista any, err error) error {
		if err != nil {
			if tipo != "hive" {
				return fmt.Errorf("%s: %s: %w", arq, artefato, err)
			}
			fmt.Fprintf(os.Stderr, "%s: %s: %v\n", arq, artefato, err)
			return nil
		}
		raw, _ := json.Marshal(lista)
		var itens []json.RawMessage
		_ = json.Unmarshal(raw, &itens)
		for _, it := range itens {
			if err := escrever(artefato, arq, it); err != nil {
				return err
			}
		}
		return nil
	}
	nome := strings.ToUpper(filepath.Base(arq))
	sistema := existe(`Select`) && existe(ControlSetOu(h))
	if quer("amcache") && (tipo == "amcache" || existe(`Root\InventoryApplicationFile`) || existe(`Root\File`)) {
		es, err := registro.Amcache(h)
		if err := emitir("amcache", es, err); err != nil {
			return err
		}
	}
	if sistema || tipo != "hive" {
		if quer("shimcache") {
			es, err := registro.Shimcache(h)
			if err := emitir("shimcache", es, err); err != nil {
				return err
			}
		}
		if quer("bam") {
			es, err := registro.BAM(h)
			if err := emitir("bam", es, err); err != nil {
				return err
			}
		}
		if quer("servicos") {
			es, err := registro.Servicos(h)
			if err := emitir("servicos", es, err); err != nil {
				return err
			}
		}
		if quer("usb") {
			es, err := registro.USB(h)
			if err := emitir("usb", es, err); err != nil {
				return err
			}
		}
	}
	if quer("userassist") && (tipo == "userassist" || strings.Contains(nome, "NTUSER")) {
		es, err := registro.UserAssist(h)
		if err := emitir("userassist", es, err); err != nil {
			return err
		}
	}
	if quer("autoexec") {
		tipoHive := "SOFTWARE"
		switch {
		case sistema:
			tipoHive = "SYSTEM"
		case strings.Contains(nome, "NTUSER"):
			tipoHive = "NTUSER"
		}
		if err := emitir("autoexec", registro.Autoexecucoes(h, tipoHive), nil); err != nil {
			return err
		}
	}
	return nil
}

// ControlSetOu devolve o conjunto de controle em uso (atalho para o pacote registro).
func ControlSetOu(h *registro.Hive) string { return registro.ControlSet(h) }
