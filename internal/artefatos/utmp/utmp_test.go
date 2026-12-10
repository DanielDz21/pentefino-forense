package utmp

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var reCampo = regexp.MustCompile(`\[([^\]]*)\]`)

// Lê o binário gerado pelo utmpdump e confere com o texto que o gerou.
func TestConfereComUtmpdump(t *testing.T) {
	for _, nome := range []string{"wtmp", "btmp"} {
		b, err := os.ReadFile("testdata/" + nome)
		if err != nil {
			t.Fatal(err)
		}
		var obtido []string
		n, err := Ler(bytes.NewReader(b), func(r Registro) error {
			end := r.Endereco
			if end == "" {
				end = "0.0.0.0"
			}
			obtido = append(obtido, fmt.Sprintf("%d|%d|%s|%s|%s|%s|%s|%s", r.Tipo, r.PID, strings.TrimSpace(r.ID), r.Usuario, r.Terminal, r.Origem, end,
				r.Horario.Format("2006-01-02T15:04:05,000000+00:00")))
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		f, _ := os.Open("testdata/" + nome + ".txt")
		var esperado []string
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var c []string
			for _, m := range reCampo.FindAllStringSubmatch(sc.Text(), -1) {
				c = append(c, strings.TrimSpace(m[1]))
			}
			// Atoi lê em base 10; o Sscan trataria "02345" como octal.
			tipo, _ := strconv.Atoi(c[0])
			pid, _ := strconv.Atoi(c[1])
			esperado = append(esperado, fmt.Sprintf("%d|%d|%s|%s|%s|%s|%s|%s", tipo, pid, c[2], c[3], c[4], c[5], c[6], c[7]))
		}
		f.Close()
		if n != len(esperado) || strings.Join(obtido, "\n") != strings.Join(esperado, "\n") {
			t.Errorf("%s:\nobtido\n%s\nesperado\n%s", nome, strings.Join(obtido, "\n"), strings.Join(esperado, "\n"))
		}
	}
}

func TestRestoCortado(t *testing.T) {
	b, _ := os.ReadFile("testdata/wtmp")
	n, err := Ler(bytes.NewReader(b[:384*2+100]), func(Registro) error { return nil })
	if n != 2 || err != nil {
		t.Errorf("n=%d err=%v", n, err)
	}
}

func FuzzLer(f *testing.F) {
	b, _ := os.ReadFile("testdata/wtmp")
	f.Add(b)
	f.Fuzz(func(t *testing.T, d []byte) {
		_, _ = Ler(bytes.NewReader(d), func(Registro) error { return nil })
	})
}
