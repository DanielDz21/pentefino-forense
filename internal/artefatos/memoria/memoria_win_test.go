package memoria

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const amostraWin, kernelWin = "windows_2022_20348", "D801A9AFC0FB7761380800F708633DEA1"

// amostrasWin são os recortes de testdata/, um por sistema conferido, com a
// identificação do kernel de cada um. Os testes de leitura rodam em todos.
var amostrasWin = []struct{ dir, kernel string }{
	{amostraWin, kernelWin},
	{"windows_10_19045", "68A17FAF3012B7846079AEECDBE0A5831"},
	{"windows_11_26100", "953A8DE880B0818C32DA2DEC1D79C2D91"},
}

func emCadaAmostraWin(t *testing.T, f func(t *testing.T, amostra, kernel string)) {
	for _, a := range amostrasWin {
		t.Run(a.dir, func(t *testing.T) { f(t, a.dir, a.kernel) })
	}
}

// Remendo é uma troca de 8 bytes na imagem de teste (posição no arquivo LiME).
type Remendo struct {
	Posicao int64  `json:"posicao"`
	Valor   uint64 `json:"valor"`
}

// abrirWin abre o recorte de testdata/ (origem no LEIAME.md de lá) com o
// perfil embutido daquele kernel.
func abrirWin(t testing.TB, lime []byte, kernelWin string) (*Windows, *Imagem, error) {
	img, err := AbrirLiME(bytes.NewReader(lime), int64(len(lime)))
	if err != nil {
		return nil, nil, err
	}
	v, err := VarrerWindows(img)
	if err != nil {
		return nil, nil, err
	}
	pf, err := BuscarPerfilWindows(kernelWin, "")
	if err != nil {
		t.Fatal(err)
	}
	w, err := AbrirWindows(img, v, pf)
	return w, img, err
}

// O recorte é lido e comparado com o que o próprio Windows informou no mesmo
// instante (referencia.txt): processos, executáveis, linhas de comando, os
// módulos do processo de teste e a região injetada.
func TestImagemWindows(t *testing.T) { emCadaAmostraWin(t, imagemWindows) }

func imagemWindows(t *testing.T, amostraWin, kernelWin string) {
	lime := lerGz(t, filepath.Join("testdata", amostraWin, "ram.lime.gz"))
	img, _ := AbrirLiME(bytes.NewReader(lime), int64(len(lime)))
	v, err := VarrerWindows(img)
	// a imagem pode ter restos de outro kernel (o da instalação); o desta máquina tem de estar entre os achados
	if err != nil || len(v.DTBs) < 20 || !slices.Contains(v.Kernels, kernelWin) {
		t.Fatalf("varredura: %d tabelas de páginas, kernels %v, erro %v", len(v.DTBs), v.Kernels, err)
	}
	w, _, err := abrirWin(t, lime, kernelWin)
	if err != nil {
		t.Fatal(err)
	}
	ps, err := w.Processos(true)
	if err != nil {
		t.Fatal(err)
	}
	fora, err := w.VarrerProcessos(ps, true)
	if err != nil {
		t.Fatal(err)
	}
	conferirComReferenciaWindows(t, ps, fora, filepath.Join("testdata", amostraWin, "referencia.txt"))
	conferirFundoWindows(t, w, ps, filepath.Join("testdata", amostraWin, "referencia.txt"))
	// processo já terminado, ainda na memória, depende do momento da máquina;
	// que a varredura acha processo fora da lista é provado em TestProcessoTiradoDaLista
	t.Logf("processos só na varredura (já terminados): %d", len(fora))
	for _, p := range ps {
		if p.PID == 4 && (p.Nome != "System" || p.PPID != 0 || p.Criacao.Year() != 2026 || !p.Saida.IsZero() || p.Threads < 20) {
			t.Errorf("System: %+v", p)
		}
	}
}

// Processo tirado da lista do kernel (o que um rootkit faz: troca os dois
// ponteiros dos vizinhos) some da lista e tem de aparecer na varredura, ativo.
func TestProcessoTiradoDaLista(t *testing.T) { emCadaAmostraWin(t, processoTiradoDaLista) }

func processoTiradoDaLista(t *testing.T, amostraWin, kernelWin string) {
	lime := lerGz(t, filepath.Join("testdata", amostraWin, "ram.lime.gz"))
	w, img, err := abrirWin(t, lime, kernelWin)
	if err != nil {
		t.Fatal(err)
	}
	// acha o elo do processo de teste "limpo" (ping -n 100001) e os vizinhos
	elo := w.c("_EPROCESS.ActiveProcessLinks")
	cabeca := w.Base + w.pf.Simbolos["PsActiveProcessHead"]
	var alvo uint64
	for atual, _ := w.u64(w.dtb, cabeca); atual != cabeca; atual, _ = w.u64(w.dtb, atual) {
		p, ok := w.processo(func(d uint64, b []byte) error { return w.ler(w.dtb, atual-elo+d, b) })
		if !ok {
			t.Fatal("lista ilegível")
		}
		w.detalhar(&p, false)
		if strings.Contains(p.LinhaDeComando, "-n 100001") {
			alvo = atual
		}
	}
	if alvo == 0 {
		t.Fatal("processo de teste não encontrado")
	}
	seguinte, _ := w.u64(w.dtb, alvo)
	anterior, _ := w.u64(w.dtb, alvo+8)
	var remendos []Remendo
	escrever := func(virt, valor uint64) {
		fis, err := w.traduzir(w.dtb, virt)
		if err != nil {
			t.Fatal(err)
		}
		f := img.faixaDe(fis)
		r := Remendo{Posicao: f.posicao + int64(fis-f.Inicio), Valor: valor}
		for i := 0; i < 8; i++ {
			lime[r.Posicao+int64(i)] = byte(valor >> (8 * i))
		}
		remendos = append(remendos, r)
	}
	escrever(anterior, seguinte)   // anterior.Flink = seguinte
	escrever(seguinte+8, anterior) // seguinte.Blink = anterior
	// os mesmos dois remendos ficam em testdata/ para o teste das regras de
	// análise, que não enxerga o interior deste pacote
	arqRemendo := filepath.Join("testdata", amostraWin, "tirar_da_lista.json")
	js, _ := json.Marshal(remendos)
	if os.Getenv("PENTEFINO_MEMORIA_GRAVAR") == amostraWin {
		os.WriteFile(arqRemendo, append(js, '\n'), 0o644)
	}
	if gravado, _ := os.ReadFile(arqRemendo); strings.TrimSpace(string(gravado)) != string(js) {
		t.Errorf("%s não corresponde à imagem: %s x %s", arqRemendo, gravado, js)
	}

	w, _, err = abrirWin(t, lime, kernelWin)
	if err != nil {
		t.Fatal(err)
	}
	ps, err := w.Processos(true)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ps {
		if strings.Contains(p.LinhaDeComando, "-n 100001") {
			t.Fatal("o processo continua na lista")
		}
	}
	fora, _ := w.VarrerProcessos(ps, true)
	achou := 0
	for _, p := range fora {
		if p.Saida.IsZero() {
			achou++
			if p.Nome != "PING.EXE" || p.NaLista || p.Threads == 0 || !strings.Contains(p.LinhaDeComando, "-n 100001") || len(p.Regioes) < 5 ||
				!strings.HasSuffix(p.Executavel, `\Windows\System32\PING.EXE`) {
				t.Errorf("processo escondido lido errado: %+v", p)
			}
		}
	}
	if achou != 1 {
		t.Errorf("esperava um processo ativo fora da lista, achei %d", achou)
	}
}

// Módulo do kernel tirado da lista de carregados (os dois ponteiros dos
// vizinhos trocados, como no processo): some da lista e tem de aparecer na
// varredura, ainda carregado.
func TestModuloTiradoDaLista(t *testing.T) { emCadaAmostraWin(t, moduloTiradoDaLista) }

const moduloDeTeste = "null.sys"

func moduloTiradoDaLista(t *testing.T, amostraWin, kernelWin string) {
	lime := lerGz(t, filepath.Join("testdata", amostraWin, "ram.lime.gz"))
	w, img, err := abrirWin(t, lime, kernelWin)
	if err != nil {
		t.Fatal(err)
	}
	antes, err := w.Modulos()
	if err != nil {
		t.Fatal(err)
	}
	elo := w.c("_KLDR_DATA_TABLE_ENTRY.InLoadOrderLinks")
	cabeca := w.Base + w.pf.Simbolos["PsLoadedModuleList"]
	var alvo uint64
	for atual, _ := w.u64(w.dtb, cabeca); atual != cabeca; atual, _ = w.u64(w.dtb, atual) {
		m, ok := w.modulo(func(d uint64, b []byte) error { return w.ler(w.dtb, atual-elo+d, b) })
		if !ok {
			t.Fatal("lista ilegível")
		}
		if strings.EqualFold(m.Nome, moduloDeTeste) {
			alvo = atual
		}
	}
	if alvo == 0 {
		t.Fatalf("módulo %s não encontrado", moduloDeTeste)
	}
	seguinte, _ := w.u64(w.dtb, alvo)
	anterior, _ := w.u64(w.dtb, alvo+8)
	var remendos []Remendo
	escrever := func(virt, valor uint64) {
		fis, err := w.traduzir(w.dtb, virt)
		if err != nil {
			t.Fatal(err)
		}
		f := img.faixaDe(fis)
		r := Remendo{Posicao: f.posicao + int64(fis-f.Inicio), Valor: valor}
		for i := 0; i < 8; i++ {
			lime[r.Posicao+int64(i)] = byte(valor >> (8 * i))
		}
		remendos = append(remendos, r)
	}
	escrever(anterior, seguinte)
	escrever(seguinte+8, anterior)
	arqRemendo := filepath.Join("testdata", amostraWin, "tirar_modulo.json")
	js, _ := json.Marshal(remendos)
	if os.Getenv("PENTEFINO_MEMORIA_GRAVAR") == amostraWin {
		os.WriteFile(arqRemendo, append(js, '\n'), 0o644)
	}
	if gravado, _ := os.ReadFile(arqRemendo); strings.TrimSpace(string(gravado)) != string(js) {
		t.Errorf("%s não corresponde à imagem: %s x %s", arqRemendo, gravado, js)
	}

	if w, _, err = abrirWin(t, lime, kernelWin); err != nil {
		t.Fatal(err)
	}
	ms, err := w.Modulos()
	if err != nil || len(ms) != len(antes)-1 {
		t.Fatalf("lista depois do remendo: %d módulos (antes %d), erro %v", len(ms), len(antes), err)
	}
	for _, m := range ms {
		if strings.EqualFold(m.Nome, moduloDeTeste) {
			t.Fatal("o módulo continua na lista")
		}
	}
	fora, err := w.VarrerModulos(ms)
	if err != nil {
		t.Fatal(err)
	}
	achou := 0
	for _, m := range fora {
		if m.Escondido() {
			achou++
			if !strings.EqualFold(m.Nome, moduloDeTeste) || m.NaLista || !strings.HasSuffix(strings.ToLower(m.Caminho), `\drivers\`+moduloDeTeste) || m.Tamanho < TamPagina {
				t.Errorf("módulo escondido lido errado: %+v", m)
			}
		}
	}
	if achou != 1 {
		t.Errorf("esperava um módulo carregado fora da lista, achei %d (%+v)", achou, fora)
	}
}

// O PDB de teste é um recorte do PDB de verdade daquele kernel; o perfil que
// sai dele tem de ser o embutido.
func TestPDB(t *testing.T) {
	p, err := LerPDB(lerGz(t, filepath.Join("testdata", amostraWin, "ntkrnlmp_recorte.pdb.gz")))
	if err != nil {
		t.Fatal(err)
	}
	pf, err := p.Perfil()
	if err != nil {
		t.Fatal(err)
	}
	emb, err := BuscarPerfilWindows(kernelWin, "")
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(pf)
	b, _ := json.Marshal(emb)
	if !bytes.Equal(a, b) {
		t.Errorf("perfil do PDB diferente do embutido:\n%s\n%s", a, b)
	}
	// valores conhecidos desta compilação (os mesmos que o WinDbg mostra com dt nt!_EPROCESS)
	if c, _ := p.Campo("_EPROCESS", "UniqueProcessId"); c.Deslocamento != 0x440 || c.Tamanho != 8 {
		t.Errorf("_EPROCESS.UniqueProcessId: %+v", c)
	}
	if c, _ := p.Campo("_MMVAD_SHORT", "u.VadFlags.Protection"); c.Deslocamento != 0x30 || c.Bit != 7 || c.Bits != 5 {
		t.Errorf("_MMVAD_SHORT.u.VadFlags.Protection: %+v", c)
	}
	if tam, ok := p.Tamanho("_EPROCESS"); !ok || tam != 0xb80 {
		t.Errorf("tamanho de _EPROCESS: %#x", tam)
	}
	if _, err := p.Campo("_EPROCESS", "CampoQueNaoExiste"); err == nil {
		t.Error("campo inexistente devia dar erro")
	}
	if _, err := p.Campo("_ESTRUTURA_QUE_NAO_EXISTE", "x"); err == nil {
		t.Error("estrutura inexistente devia dar erro")
	}
	if _, ok := p.Simbolo("PsActiveProcessHead"); !ok {
		t.Error("símbolo PsActiveProcessHead")
	}
	if _, err := LerPDB([]byte("isto não é um PDB, é só um texto com mais de cinquenta e seis bytes de tamanho")); err == nil {
		t.Error("arquivo que não é PDB devia ser recusado")
	}
}

// Em todo recorte, o perfil que sai do PDB recortado é o embutido.
func TestPerfisDosRecortes(t *testing.T) {
	emCadaAmostraWin(t, func(t *testing.T, amostra, kernel string) {
		p, err := LerPDB(lerGz(t, filepath.Join("testdata", amostra, "ntkrnlmp_recorte.pdb.gz")))
		if err != nil {
			t.Fatal(err)
		}
		pf, err := p.Perfil()
		if err != nil {
			t.Fatal(err)
		}
		emb, err := BuscarPerfilWindows(kernel, "")
		if err != nil {
			t.Fatal(err)
		}
		a, _ := json.Marshal(pf)
		b, _ := json.Marshal(emb)
		if !bytes.Equal(a, b) {
			t.Errorf("perfil do PDB diferente do embutido:\n%s\n%s", a, b)
		}
	})
}

// Perfil de outro kernel, incompleto ou com números absurdos é recusado; a
// leitura nunca segue com números de outra compilação.
func TestPerfilErrado(t *testing.T) {
	lime := lerGz(t, filepath.Join("testdata", amostraWin, "ram.lime.gz"))
	img, _ := AbrirLiME(bytes.NewReader(lime), int64(len(lime)))
	v, _ := VarrerWindows(img)
	bom, _ := BuscarPerfilWindows(kernelWin, "")
	copia := func(mexer func(*PerfilWindows)) *PerfilWindows {
		b, _ := json.Marshal(bom)
		var pf PerfilWindows
		json.Unmarshal(b, &pf)
		mexer(&pf)
		return &pf
	}
	if _, err := AbrirWindows(img, v, copia(func(p *PerfilWindows) { p.GUID = "00000000000000000000000000000000A1" })); err == nil || !strings.Contains(err.Error(), "outra compilação") {
		t.Errorf("perfil de outro kernel: %v", err)
	}
	if _, err := AbrirWindows(img, v, copia(func(p *PerfilWindows) { delete(p.Campos, "_EPROCESS.VadRoot") })); err == nil {
		t.Error("perfil sem campo obrigatório devia ser recusado")
	}
	if _, err := AbrirWindows(img, v, copia(func(p *PerfilWindows) { p.Simbolos["PsInitialSystemProcess"] += 8 })); err == nil {
		t.Error("símbolo errado: o processo inicial não é o System, devia ser recusado")
	}
	// campos fora do lugar não derrubam a leitura: no máximo ela sai sem processos
	for _, campo := range camposDoPerfil {
		campo = strings.TrimSuffix(campo, "?")
		if w, err := AbrirWindows(img, v, copia(func(p *PerfilWindows) { p.Campos[campo] = CampoPDB{Deslocamento: 65000, Bit: 60, Bits: 4} })); err == nil {
			ps, _ := w.Processos(true)
			_, _ = w.VarrerProcessos(ps, true)
		}
	}
	if _, err := BuscarPerfilWindows("../"+kernelWin, ""); err == nil {
		t.Error("identificação com caminho devia ser recusada")
	}
	if _, err := BuscarPerfilWindows("ABCDEF", t.TempDir()); err == nil {
		t.Error("perfil inexistente devia dar erro")
	}
	if _, err := LerPerfilWindows([]byte(`{"guid":"X","simbolos":{},"campos":{}}`)); err == nil {
		t.Error("perfil vazio devia ser recusado")
	}
	if got := PerfisEmbutidos(); len(got) != len(amostrasWin) || !slices.Contains(got, kernelWin) {
		t.Errorf("perfis embutidos: %v", got)
	}
}

func FuzzPDB(f *testing.F) {
	f.Add(lerGz(f, filepath.Join("testdata", amostraWin, "ntkrnlmp_recorte.pdb.gz")))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := LerPDB(b)
		if err != nil {
			return
		}
		_, _ = p.Perfil()
		for _, e := range estruturasDoPerfil {
			_, _ = p.Tamanho(e)
			_, _ = p.Campo(e, "u.VadFlags.Protection")
		}
	})
}

// Bytes trocados no PDB em posições variadas: o diretório, os tipos e os
// símbolos estragados não podem derrubar nem prender o leitor.
func FuzzPDBEstragado(f *testing.F) {
	pdb := lerGz(f, filepath.Join("testdata", amostraWin, "ntkrnlmp_recorte.pdb.gz"))
	f.Add(uint32(13000), uint32(3), byte(0xff))
	f.Add(uint32(40), uint32(1), byte(0x00))
	f.Fuzz(func(t *testing.T, pos, passo uint32, valor byte) {
		b := append([]byte{}, pdb...)
		for i := 0; i < 16; i++ {
			b[(uint64(pos)+uint64(i)*(uint64(passo)%4099+1))%uint64(len(b))] ^= valor
		}
		if p, err := LerPDB(b); err == nil {
			_, _ = p.Perfil()
		}
	})
}

func FuzzImagemWindows(f *testing.F) {
	lime := lerGz(f, filepath.Join("testdata", amostraWin, "ram.lime.gz"))
	f.Add(uint32(100), uint32(7), byte(0xff))
	f.Add(uint32(4000000), uint32(1), byte(0x00))
	f.Fuzz(func(t *testing.T, pos, passo uint32, valor byte) {
		b := append([]byte{}, lime...)
		for i := 0; i < 64; i++ {
			b[(uint64(pos)+uint64(i))%uint64(len(b))] ^= valor
		}
		for i := uint64(pos); i < uint64(len(b)); i += uint64(passo)*65537 + 1 {
			b[i] = valor
		}
		if w, _, err := abrirWin(t, b, kernelWin); err == nil {
			ps, _ := w.Processos(true)
			_, _ = w.VarrerProcessos(ps, true)
			ms, _ := w.Modulos()
			_, _ = w.VarrerModulos(ms)
			for _, p := range ps {
				for _, r := range p.Regioes {
					if r.Privada && r.Protecao == "rwx" {
						_, _ = w.LerRegiao(p, r, 1<<16)
					}
				}
			}
		}
	})
}
