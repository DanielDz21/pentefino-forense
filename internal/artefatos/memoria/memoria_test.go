package memoria

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func lerGz(t testing.TB, arq string) []byte {
	t.Helper()
	f, err := os.Open(arq)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// amostra carrega um dos recortes de testdata/ (origem no LEIAME.md de lá).
type amostra struct {
	lime, btf, kallsyms []byte
}

func carregar(t testing.TB, nome string) amostra {
	d := filepath.Join("testdata", nome)
	ks, err := os.ReadFile(filepath.Join(d, "kallsyms.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return amostra{lerGz(t, filepath.Join(d, "ram.lime.gz")), lerGz(t, filepath.Join(d, "btf_vmlinux.gz")), ks}
}

func (a amostra) abrir() (*Kernel, error) {
	img, err := AbrirLiME(bytes.NewReader(a.lime), int64(len(a.lime)))
	if err != nil {
		return nil, err
	}
	tipos, err := LerBTF(a.btf)
	if err != nil {
		return nil, err
	}
	simb, err := LerKallsyms(bytes.NewReader(a.kallsyms))
	if err != nil {
		return nil, err
	}
	return AbrirKernel(img, tipos, simb)
}

var amostras = []struct {
	nome   string
	niveis int
}{{"ubuntu_5.15", 4}, {"ubuntu_6.8", 4}, {"ubuntu_6.8_5niveis", 5}, {"ubuntu_7.0", 4}}

// Cada recorte é lido e comparado com o que a máquina de origem informou por
// /proc no mesmo instante (processos.txt e mapas.txt).
func TestImagensReais(t *testing.T) {
	for _, am := range amostras {
		t.Run(am.nome, func(t *testing.T) {
			k, err := carregar(t, am.nome).abrir()
			if err != nil {
				t.Fatal(err)
			}
			versao, _ := os.ReadFile(filepath.Join("testdata", am.nome, "proc_version"))
			if k.niveis != am.niveis || !strings.HasPrefix(strings.TrimSpace(string(versao)), strings.SplitN(k.Versao, " (Ubuntu ", 2)[0]) {
				t.Errorf("níveis %d, versão %q; /proc/version: %q", k.niveis, k.Versao, versao)
			}
			ps, err := k.Processos(true)
			if err != nil {
				t.Fatal(err)
			}
			conferirComReferencia(t, ps, filepath.Join("testdata", am.nome))
			conferirFundo(t, k, ps, filepath.Join("testdata", am.nome))
			var rwx, apagado, comLinha int
			for _, p := range ps {
				if p.ExecutavelApagado && p.Executavel == "/tmp/apagado" {
					apagado++
				}
				if p.LinhaDeComando == "/bin/alvo rwx" {
					comLinha++
					for _, r := range p.Regioes {
						if r.Arquivo == "" && r.Leitura && r.Escrita && r.Execucao && r.Fim-r.Inicio == 8192 {
							rwx++
						}
					}
				}
				if p.PID == 1 && ((p.Nome != "init" && p.Nome != "busybox") || p.PPID != 0 || p.DoKernel || p.Executavel != "/bin/busybox" || len(p.Regioes) == 0) {
					t.Errorf("PID 1: %+v", p)
				}
				if p.PID == 2 && (p.Nome != "kthreadd" || !p.DoKernel || len(p.Regioes) != 0) {
					t.Errorf("PID 2: %+v", p)
				}
			}
			if rwx != 1 || apagado != 1 || comLinha != 1 {
				t.Errorf("cenários do laboratório: região rwx anônima %d, executável apagado %d, linha de comando %d (esperado 1 de cada)", rwx, apagado, comLinha)
			}
		})
	}
}

// Símbolos de outra inicialização (ou de outro kernel) têm de ser recusados:
// é a regra de nunca chutar.
func TestSimbolosDeOutraMaquina(t *testing.T) {
	a, b := carregar(t, "ubuntu_6.8"), carregar(t, "ubuntu_7.0")
	a.kallsyms = b.kallsyms
	if _, err := a.abrir(); err == nil || !strings.Contains(err.Error(), "não localizado") {
		t.Errorf("kallsyms de outra máquina devia ser recusado: %v", err)
	}
	c := carregar(t, "ubuntu_6.8")
	c.kallsyms = []byte("0000000000000000 D init_task\n0000000000000000 D linux_banner\n0000000000000000 D init_top_pgt\n")
	if _, err := c.abrir(); err == nil || !strings.Contains(err.Error(), "zerados") {
		t.Errorf("kallsyms zerado devia ser recusado com a explicação: %v", err)
	}
	c.kallsyms = []byte("ffffffff81000000 T _text\n")
	if _, err := c.abrir(); err == nil {
		t.Error("kallsyms sem os símbolos necessários devia ser recusado")
	}
}

func TestEntradasInvalidas(t *testing.T) {
	if _, err := AbrirLiME(bytes.NewReader([]byte("isto não é uma imagem de memória, é só texto")), 44); err == nil {
		t.Error("arquivo que não é LiME devia ser recusado")
	}
	if _, err := AbrirLiME(bytes.NewReader(nil), 0); err == nil {
		t.Error("arquivo vazio devia ser recusado")
	}
	if _, err := LerBTF([]byte("não é BTF, é texto comum com mais de 24 bytes")); err == nil {
		t.Error("arquivo que não é BTF devia ser recusado")
	}
	a := carregar(t, "ubuntu_6.8")
	// imagem cortada depois do primeiro megabyte: o que foi lido fica, o resto dá erro limpo
	img, err := AbrirLiME(bytes.NewReader(a.lime[:len(a.lime)/3]), int64(len(a.lime)/3))
	if err != nil || len(img.Faixas) == 0 {
		t.Fatalf("imagem cortada: %v", err)
	}
	if err := img.LerFisico(1<<50, make([]byte, 8)); err != ErrAusente {
		t.Errorf("endereço fora da imagem: %v", err)
	}
	tipos, _ := LerBTF(a.btf)
	if tipos.Tem("task_struct", "campo_que_nao_existe") || !tipos.Tem("task_struct", "comm") {
		t.Error("consulta de campo do BTF")
	}
	if c, err := tipos.Campo("task_struct", "comm"); err != nil || c.Tamanho != 16 || c.Elementos != 16 {
		t.Errorf("task_struct.comm: %+v %v", c, err)
	}
	if _, err := tipos.Campo("estrutura_que_nao_existe", "x"); err == nil {
		t.Error("estrutura inexistente devia dar erro")
	}
}

// Bytes trocados em qualquer ponto da imagem, dos tipos ou dos símbolos não
// podem derrubar nem prender o leitor.
func FuzzImagem(f *testing.F) {
	a := carregar(f, "ubuntu_6.8")
	b := carregar(f, "ubuntu_5.15")
	f.Add(uint32(100), uint32(7), byte(0xff), false)
	f.Add(uint32(40000), uint32(1), byte(0x00), true)
	f.Fuzz(func(t *testing.T, pos, passo uint32, valor byte, antiga bool) {
		am := a
		if antiga {
			am = b
		}
		lime := append([]byte{}, am.lime...)
		if passo == 0 {
			passo = 1
		}
		// estraga um trecho de 64 bytes e mais alguns bytes espalhados
		for i := 0; i < 64; i++ {
			lime[(uint64(pos)+uint64(i))%uint64(len(lime))] ^= valor
		}
		for i := uint64(pos); i < uint64(len(lime)); i += uint64(passo)*4099 + 1 {
			lime[i] = valor
		}
		am.lime = lime
		if k, err := am.abrir(); err == nil {
			ps, _ := k.Processos(true)
			_, _ = k.Modulos()
			_, _ = k.Soquetes(ps)
			for _, p := range ps {
				for _, r := range p.Regioes {
					if r.Arquivo == "" && r.Execucao {
						_, _ = k.LerRegiao(p, r, 1<<16)
					}
				}
			}
		}
	})
}

func FuzzBTF(f *testing.F) {
	f.Add(carregar(f, "ubuntu_7.0").btf)
	f.Add([]byte{0x9f, 0xeb, 1, 0, 24, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 12, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 8, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		tp, err := LerBTF(b)
		if err != nil {
			return
		}
		for _, e := range estruturasUsadas {
			for _, c := range []string{"comm", "tasks", "f_path.dentry", "d_name.name", "slot", "mm_mt", "vm_flags", "mem", "core_layout.base", "__sk_common.skc_net.net", "__sk_common.skc_v6_daddr", "fdt", "list"} {
				_, _ = tp.Campo(e, c)
			}
		}
	})
}

func FuzzLiME(f *testing.F) {
	a := carregar(f, "ubuntu_5.15").lime
	f.Add(a[:4096+64])
	f.Fuzz(func(t *testing.T, b []byte) {
		if img, err := AbrirLiME(bytes.NewReader(b), int64(len(b))); err == nil {
			_ = img.LerFisico(0, make([]byte, 64))
			_ = img.Total()
		}
	})
}

// Um registro da lista de módulos que não pode ser lido da imagem (página que
// a captura não trouxe) tem de virar erro, e nada pode ser dado como
// escondido: o módulo ilegível continua em /sys/module e, sem isso, sairia
// como rootkit. Visto numa captura com o AVML no executor do GitHub Actions.
func TestListaDeModulosIncompleta(t *testing.T) {
	a := carregar(t, "ubuntu_7.0")
	k, err := a.abrir()
	if err != nil {
		t.Fatal(err)
	}
	inteira, err := k.Modulos()
	if err != nil {
		t.Fatal(err)
	}
	oLista, _ := k.desl("module", "list")
	oNome, _ := k.desl("module", "name")
	no, err := k.u64(k.s["modules"])
	if err != nil {
		t.Fatal(err)
	}
	fis, err := k.traduzir(k.pgd, no-oLista+oNome)
	if err != nil {
		t.Fatal(err)
	}
	f := k.img.faixaDe(fis)
	if f == nil {
		t.Fatal("nome do primeiro módulo fora da imagem")
	}
	// apaga o nome do primeiro módulo da lista numa cópia da imagem
	estragada := amostra{append([]byte(nil), a.lime...), a.btf, a.kallsyms}
	pos := f.posicao + int64(fis-f.Inicio)
	clear(estragada.lime[pos : pos+56])
	k2, err := estragada.abrir()
	if err != nil {
		t.Fatal(err)
	}
	ms, err := k2.Modulos()
	if err == nil || !strings.Contains(err.Error(), "1 registro(s) da lista de módulos") {
		t.Fatalf("lista com registro ilegível tem de dar erro: %v", err)
	}
	if len(ms) != len(inteira)-1 {
		t.Errorf("módulos lidos: %d, esperado %d", len(ms), len(inteira)-1)
	}
	for _, m := range ms {
		if m.Escondido() {
			t.Errorf("com a lista incompleta, %s foi dado como escondido", m.Nome)
		}
	}
}
