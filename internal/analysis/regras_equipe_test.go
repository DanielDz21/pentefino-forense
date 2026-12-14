package analysis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func escreverRegras(t *testing.T, conteudo string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "r.yaml"), []byte(conteudo), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRegrasEquipeExemploDisparaNosTresFormatos(t *testing.T) {
	regras, err := CarregarRegrasEquipe(filepath.Join("..", "..", "docs", "exemplos", "regras"))
	if err != nil {
		t.Fatal(err)
	}
	if len(regras) != 3 {
		t.Fatalf("%d regras no exemplo", len(regras))
	}
	dir := coletaFalsa(t, "equipe", map[string]string{
		"arquivos/etc/cron.d/lab":       "# pentefino-lab em comentário não conta\n*/5 * * * * root /bin/true pentefino-lab\n0 1 * * * root /bin/true pentefino-lab backup-oficial\n0 2 * * * root /bin/true\n",
		"persistencia/cron_alvos.jsonl": `{"caminho":"/opt/a.sh","estado":"arquivo","modo":"-rwxrwxrwx"}` + "\n" + `{"caminho":"/opt/b.sh","estado":"arquivo","modo":"-rwxr-xr-x"}` + "\n" + `{"caminho":"/opt/c","estado":"ausente"}` + "\nlinha que não é JSON\n",
		"processos/processos_proc.csv":  procHdr + "10,1,x,0,2027-01-01T00:00:00Z,/home/ana/x,false,aa,/home/ana/x,/\n11,1,y,1000,2027-01-01T00:00:00Z,/home/ana/y,false,aa,/home/ana/y,/\n12,1,z,0,2027-01-01T00:00:00Z,/home/ana/z,false,aa,/home/ana/z,/\n",
	})
	r, err := Analisar(dir, Opcoes{Regras: filepath.Join("..", "..", "docs", "exemplos", "regras")}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	por := map[string]Achado{}
	for _, a := range r.Achados {
		por[a.Regra] = a
	}
	if a := por["equipe.cron_fora_do_expediente"]; len(a.Evidencias) != 1 || a.Severidade != Media || !strings.Contains(a.Evidencias[0].Trecho, "*/5") {
		t.Errorf("linhas: %+v", a)
	}
	if a := por["equipe.script_do_cron_gravavel"]; len(a.Evidencias) != 1 || a.Severidade != Alta || !strings.Contains(a.Evidencias[0].Trecho, "/opt/a.sh") {
		t.Errorf("jsonl: %+v", a)
	}
	if a := por["equipe.processo_de_root_em_home"]; len(a.Evidencias) != 2 || !strings.Contains(a.Titulo, "(2 ocorrências)") || !strings.Contains(a.Explicacao, "Regra da equipe, de equipe.yaml") {
		t.Errorf("csv: %+v", a)
	}
	// a regra marcada como linux não roda numa coleta de Windows
	win := coletaFalsaSO(t, "windows", "w", map[string]string{"processos/processos_proc.csv": procHdr + "10,1,x,0,,/home/ana/x,false,aa,x,/\n"})
	cw, _ := Abrir(win)
	defer cw.Fechar()
	if as := AplicarRegrasEquipe(cw, regras); len(as) != 0 {
		t.Errorf("regra de linux disparou em windows: %+v", as)
	}
}

func TestRegrasEquipeValidacao(t *testing.T) {
	base := "regras:\n  - id: equipe.x\n    titulo: T\n    severidade: alta\n    onde: 'a/*'\n    quando:\n      todas:\n        - { campo: linha, contem: x }\n    explicacao: E\n    recomendacao: R\n"
	if _, err := CarregarRegrasEquipe(escreverRegras(t, base)); err != nil {
		t.Fatalf("regra mínima válida recusada: %v", err)
	}
	casos := map[string]string{
		"severidade":                 strings.Replace(base, "severidade: alta", "severidade: urgente", 1),
		"prefixo":                    strings.Replace(base, "id: equipe.x", "id: lnx.x", 1),
		"regex":                      strings.Replace(base, "contem: x", "regex: '('", 1),
		"exatamente um":              strings.Replace(base, "contem: x", "contem: x, igual: y", 1),
		"único campo":                strings.Replace(base, "campo: linha", "campo: usuario", 1),
		"formato":                    strings.Replace(base, "onde: 'a/*'", "onde: 'a/*'\n    formato: xml", 1),
		"falta \"quando\"":           strings.Replace(base, "    quando:\n      todas:\n        - { campo: linha, contem: x }\n", "", 1),
		"explicacao":                 strings.Replace(base, "    explicacao: E\n", "", 1),
		"field severidad not found":  strings.Replace(base, "severidade: alta", "severidad: alta", 1),
		"repetido":                   base + strings.TrimPrefix(base, "regras:\n"),
		"tecnica":                    strings.Replace(base, "severidade: alta", "severidade: alta\n    tecnica: ataque", 1),
		"chave \"regras\"":           "regras: []\n",
		"padrão de arquivo inválido": strings.Replace(base, "onde: 'a/*'", "onde: 'a/[x'", 1),
	}
	for esperado, yaml := range casos {
		_, err := CarregarRegrasEquipe(escreverRegras(t, yaml))
		if err == nil || !strings.Contains(err.Error(), esperado) {
			t.Errorf("esperava erro com %q, veio: %v", esperado, err)
		}
	}
	if _, err := CarregarRegrasEquipe(t.TempDir()); err == nil {
		t.Error("pasta sem regras deveria dar erro")
	}
}

func FuzzRegrasEquipe(f *testing.F) {
	f.Add([]byte("regras:\n  - id: equipe.x\n    titulo: T\n    severidade: alta\n    onde: 'a/*'\n    formato: jsonl\n    quando:\n      todas:\n        - { campo: a.b, regex: '^x' }\n    explicacao: E\n    recomendacao: R\n"))
	f.Add([]byte("regras: [1, {id: [}]"))
	f.Fuzz(func(t *testing.T, b []byte) {
		regras, err := lerRegrasEquipe(b)
		if err != nil {
			return
		}
		for i := range regras {
			regras[i].casa(map[string]string{"linha": "texto de teste", "a.b": "x"})
		}
	})
}
