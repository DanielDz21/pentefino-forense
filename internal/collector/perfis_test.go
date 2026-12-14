package collector

import (
	"context"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

// Todo perfil embutido precisa escolher artefatos nos dois sistemas, e cada
// categoria e padrão que ele cita precisa existir em pelo menos um deles (um
// erro de digitação não pode virar perfil que coleta menos em silêncio).
func TestPerfisEmbutidos(t *testing.T) {
	perfis, err := CarregarPerfis("")
	if err != nil {
		t.Fatal(err)
	}
	if len(perfis) < 5 {
		t.Fatalf("esperava ao menos 5 perfis, há %d", len(perfis))
	}
	todos := append(ForOS("windows"), ForOS("linux")...)
	for _, p := range perfis {
		for _, so := range []string{"windows", "linux"} {
			n := 0
			for _, a := range ForOS(so) {
				if p.Seleciona(a) {
					n++
				}
			}
			if n < 5 {
				t.Errorf("perfil %s escolhe só %d artefato(s) no %s", p.ID, n, so)
			}
			if len(p.Cenarios[so]) == 0 {
				t.Errorf("perfil %s sem cenários do laboratório para %s", p.ID, so)
			}
		}
		for _, c := range p.Categorias {
			ok := false
			for _, a := range todos {
				ok = ok || a.Category == c
			}
			if !ok {
				t.Errorf("perfil %s: categoria %q não existe", p.ID, c)
			}
		}
		for _, pad := range append(append([]string{}, p.Incluir...), p.Excluir...) {
			ok := false
			for _, a := range todos {
				m, _ := path.Match(pad, a.ID)
				ok = ok || m
			}
			if !ok {
				t.Errorf("perfil %s: padrão %q não casa com nenhum artefato", p.ID, pad)
			}
		}
	}
	v, _ := AcharPerfil(perfis, "volateis")
	for _, a := range ForOS("linux") {
		if v.Seleciona(a) && a.Order > OrdemSistema {
			t.Errorf("perfil volateis não deveria coletar %s (fase %s)", a.ID, PhaseName(a.Order))
		}
	}
}

func TestPerfilDaEquipe(t *testing.T) {
	d := t.TempDir()
	meu := `perfis:
  - id: ransomware
    descricao: 'versão da equipe'
    perguntas: ['Uma só?']
    incluir: ['sistema.host']
  - id: fraude
    descricao: 'fraude interna'
    perguntas: ['Quem acessou o sistema financeiro?']
    categorias: [navegadores]
`
	if err := os.WriteFile(filepath.Join(d, "equipe.yaml"), []byte(meu), 0o644); err != nil {
		t.Fatal(err)
	}
	perfis, err := CarregarPerfis(d)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := AcharPerfil(perfis, "ransomware")
	f, ok := AcharPerfil(perfis, "Fraude")
	if r.Descricao != "versão da equipe" || !ok || f.Fonte == "" || strings.HasPrefix(f.Fonte, "embutido") {
		t.Errorf("perfis da equipe: %+v %+v", r, f)
	}
	// o mesmo arquivo continua valendo como definições de artefatos (sem artefatos)
	if _, _, err := Carregar("linux", d); err != nil {
		t.Errorf("pasta só com perfis deveria carregar: %v", err)
	}
	for _, ruim := range []string{
		"perfis:\n  - id: completo\n    descricao: x\n    perguntas: [a]\n    incluir: [x]\n",
		"perfis:\n  - id: semperguntas\n    descricao: x\n    incluir: [x]\n",
		"perfis:\n  - id: vazio\n    descricao: x\n    perguntas: [a]\n",
		"perfis:\n  - id: erro\n    descricao: x\n    perguntas: [a]\n    incluir: ['[']\n",
	} {
		d2 := t.TempDir()
		_ = os.WriteFile(filepath.Join(d2, "p.yaml"), []byte(ruim), 0o644)
		if _, err := CarregarPerfis(d2); err == nil {
			t.Errorf("deveria recusar:\n%s", ruim)
		}
	}
}

func TestRunnerRespeitaOCenario(t *testing.T) {
	grava := func(_ context.Context, _ Env, w io.Writer) error { _, err := w.Write([]byte("x")); return err }
	arts := []Artifact{
		{ID: "processos.a", Category: "processos", Order: OrdemMemoria, Output: "a.txt", Func: grava},
		{ID: "logs.b", Category: "logs", Order: OrdemLogs, Output: "b.txt", Func: grava},
		// de perfil completo, mas pedido pelo cenário: entra
		{ID: "arquivos.c", Category: "arquivos", Order: OrdemArquivos, Profile: Completo, Output: "c.txt", Func: grava},
		{ID: "processos.fora", Category: "processos", Order: OrdemMemoria, Output: "d.txt", Func: grava},
		// a captura de RAM é pedida à parte (-memoria) e não depende do perfil
		{ID: "memoria.ram", Category: "memoria", Order: OrdemRAM, Output: "e.txt", Func: grava},
	}
	cen := &PerfilCenario{ID: "teste", Categorias: []string{"processos"}, Incluir: []string{"arquivos.*"}, Excluir: []string{"processos.fora"}}
	m := &evidence.Manifest{}
	r := &Runner{Dir: t.TempDir(), Manifest: m, Log: nopLog{}, Env: Env{Profile: Completo, MaxFileSize: 1024, Cenario: cen}}
	r.Run(context.Background(), arts)
	st := map[string]string{}
	for _, e := range m.Sorted() {
		st[e.ArtifactID] = e.Status + " " + e.Error
	}
	for id, quer := range map[string]string{"processos.a": "ok ", "arquivos.c": "ok ", "memoria.ram": "ok ",
		"logs.b": "ignorado fora do perfil teste", "processos.fora": "ignorado fora do perfil teste"} {
		if st[id] != quer {
			t.Errorf("%s: %q; esperado %q", id, st[id], quer)
		}
	}
}
