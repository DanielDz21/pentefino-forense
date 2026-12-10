package analysis

import (
	"strings"
	"testing"
	"time"
)

func TestScriptRecenteNaPastaDoSite(t *testing.T) {
	agora := time.Now().UTC()
	f := func(d time.Duration) string { return agora.Add(d).Format(time.RFC3339) }
	csv := "caminho,tamanho,modo,mtime_utc,sha256\n" +
		"/var/www/html/index.php,100,-rw-r--r--," + f(-400*24*time.Hour) + ",aa\n" +
		"/var/www/html/uploads/x.php,60,-rw-r--r--," + f(-2*time.Hour) + ",bb\n" +
		"/var/www/html/logo.png,900,-rw-r--r--," + f(-time.Hour) + ",cc\n"
	r, err := Analisar(coletaFalsa(t, "web", map[string]string{"arquivos/web.csv": csv}), Opcoes{}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	var achou *Achado
	for i, a := range r.Achados {
		if a.Regra == "web.script_recente" {
			achou = &r.Achados[i]
		}
	}
	if achou == nil || achou.Severidade != Baixa || len(achou.Evidencias) != 1 || !strings.Contains(achou.Evidencias[0].Trecho, "uploads/x.php") {
		t.Fatalf("achado inesperado: %+v", achou)
	}
	// site sem alteração recente não gera achado
	antigo := "caminho,tamanho,modo,mtime_utc,sha256\n/var/www/html/index.php,100,-rw-r--r--," + f(-400*24*time.Hour) + ",aa\n"
	r, _ = Analisar(coletaFalsa(t, "web2", map[string]string{"arquivos/web.csv": antigo}), Opcoes{}, "teste")
	for _, a := range r.Achados {
		if a.Regra == "web.script_recente" {
			t.Errorf("achado em site sem alteração: %+v", a)
		}
	}
}
