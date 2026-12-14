package remoto

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestInterpretarAlvo(t *testing.T) {
	for entrada, quer := range map[string]string{
		"ana@srv01":                    "ssh://ana@srv01:22",
		"srv02:2222":                   "ssh://padrao@srv02:2222",
		"winrm://EMPRESA\\adm@ws-07":   "winrm://EMPRESA\\adm@ws-07:5986",
		"winrm://adm@10.0.0.5:15986/":  "winrm://adm@10.0.0.5:15986",
		"ssh://root@[fd00::1]:22":      "ssh://root@[fd00::1]:22",
		"ana@empresa.local@srv03:2201": "ssh://ana@empresa.local@srv03:2201",
	} {
		a, err := InterpretarAlvo(entrada, "padrao")
		if err != nil || a.String() != quer {
			t.Errorf("%s -> %s (%v), queria %s", entrada, a, err, quer)
		}
	}
	for _, ruim := range []string{"ftp://x@y", "ana@", "ana@srv:99999", "ana@srv 01", "srv'x"} {
		if _, err := InterpretarAlvo(ruim, "u"); err == nil {
			t.Errorf("%q deveria ser recusado", ruim)
		}
	}
	if _, err := InterpretarAlvo("srv", ""); err == nil {
		t.Error("sem usuário deveria falhar")
	}
	arq := filepath.Join(t.TempDir(), "alvos.txt")
	os.WriteFile(arq, []byte("# servidores\nana@srv01\n\nwinrm://adm@ws-07  # estação\nana@srv01\n"), 0o600)
	alvos, err := LerAlvos(arq, []string{"srv09"}, "ana")
	if err != nil || len(alvos) != 3 || alvos[1].Transporte != "winrm" || alvos[2].Rotulo() != "srv09" {
		t.Errorf("LerAlvos: %v %v", alvos, err)
	}
}

func TestIdentificar(t *testing.T) {
	p, arq, root, err := identificar("Linux x86_64\n0\n")
	if err != nil || p.so() != "linux" || arq != "amd64" || !root {
		t.Errorf("linux root: %v %s %v %v", p, arq, root, err)
	}
	if p, arq, root, _ = identificar("Linux aarch64\n1000"); p.so() != "linux" || arq != "arm64" || root {
		t.Error("linux arm64 sem root")
	}
	if p, arq, _, err = identificar("WINDOWS AMD64\r\n"); err != nil || p.so() != "windows" || arq != "amd64" {
		t.Errorf("windows: %v", err)
	}
	for _, ruim := range []string{"", "Darwin arm64\n501", "Linux mips\n0"} {
		if _, _, _, err := identificar(ruim); err == nil {
			t.Errorf("%q deveria falhar", ruim)
		}
	}
	// o comando do PowerShell vai codificado: nenhuma aspa chega ao cmd.exe
	if c := (windows{}).executar(`C:\Windows\Temp\x\pentefino.exe`, []string{"-caso", `a"b'c & del`}, false); strings.ContainsAny(c, `"'&`) {
		t.Errorf("comando do Windows com caractere especial: %s", c)
	}
	if c := (posix{}).executar("/var/tmp/x/pentefino", []string{"-obs", "it's; rm -rf /"}, true); c != `sudo -n '/var/tmp/x/pentefino' '-obs' 'it'\''s; rm -rf /'` {
		t.Errorf("aspas do shell: %s", c)
	}
}

func TestNTLM(t *testing.T) {
	m1 := ntlmNegociar()
	if !bytes.HasPrefix(m1, []byte("NTLMSSP\x00\x01\x00\x00\x00")) {
		t.Error("mensagem 1")
	}
	info := []byte{2, 0, 4, 0, 'D', 0, 'M', 0, 7, 0, 8, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0}
	des := make([]byte, 48)
	copy(des, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(des[8:], 2)
	binary.LittleEndian.PutUint32(des[20:], ntlmBandeiras)
	copy(des[24:], "desafio!")
	binary.LittleEndian.PutUint16(des[40:], uint16(len(info)))
	binary.LittleEndian.PutUint32(des[44:], 48)
	des = append(des, info...)
	m3, err := ntlmAutenticar(des, `EMPRESA\ana`, "senha")
	if err != nil || binary.LittleEndian.Uint32(m3[8:]) != 3 {
		t.Fatalf("mensagem 3: %v", err)
	}
	campo := func(off int) []byte {
		n, p := int(binary.LittleEndian.Uint16(m3[off:])), int(binary.LittleEndian.Uint32(m3[off+4:]))
		return m3[p : p+n]
	}
	if string(campo(28)) != string(utf16le("EMPRESA")) || string(campo(36)) != string(utf16le("ana")) {
		t.Error("domínio/usuário")
	}
	// a resposta NT traz o blob com a hora informada pelo servidor
	if nt := campo(20); len(nt) < 16+28+len(info) || !bytes.Equal(nt[16+8:16+16], []byte{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Errorf("resposta NT: % x", nt)
	}
	for _, ruim := range [][]byte{nil, []byte("NTLMSSP\x00"), des[:47], append(append([]byte{}, des[:44]...), 0xff, 0xff, 0, 0)} {
		if _, err := ntlmAutenticar(ruim, "u", "s"); err == nil {
			t.Error("desafio inválido aceito")
		}
	}
}

// sessaoLocal executa os comandos nesta máquina, no lugar do SSH.
type sessaoLocal struct{ comandos []string }

func (s *sessaoLocal) identidade() string { return "teste" }
func (s *sessaoLocal) fechar()            {}
func (s *sessaoLocal) executar(ctx context.Context, cmd string, in io.Reader, out, errw io.Writer) error {
	s.comandos = append(s.comandos, cmd)
	c := exec.CommandContext(ctx, "sh", "-c", cmd)
	c.Stdin, c.Stdout, c.Stderr = in, out, errw
	err := c.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return erroSaida{ee.ExitCode(), ""}
	}
	return err
}

func TestDispararColetaERetiraSemDeixarRastro(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("usa o shell local como máquina remota")
	}
	// "coletor" de mentira: grava um pacote na pasta dada em -saida
	falso := filepath.Join(t.TempDir(), "pentefino")
	os.WriteFile(falso, []byte(`#!/bin/sh
while [ $# -gt 0 ]; do [ "$1" = "-saida" ] && d="$2"; [ "$1" = "-caso" ] && caso="$2"; [ "$1" = "-disparado-por" ] && quem="$2"; shift; done
[ "$caso" = FALHA ] && { echo "erro: sem espaço" ; exit 1; }
mkdir -p "$d/pasta" && echo "$quem" > "$d/maquina_$caso.zip" && echo hash > "$d/maquina_$caso.zip.sha256"
`), 0o700)
	var sessoes []*sessaoLocal
	o := Opcoes{Saida: t.TempDir(), Operador: "Ana (ana@estacao)", Args: []string{"-caso", "C1"},
		Binario: func(so, arq string) (string, error) { return falso, nil },
		conectar: func(ctx context.Context, a Alvo, cr Credenciais) (sessao, error) {
			if a.Host == "fora" {
				return nil, errors.New("sem rota")
			}
			s := &sessaoLocal{}
			sessoes = append(sessoes, s)
			return s, nil
		}}
	antes, _ := filepath.Glob("/var/tmp/.pentefino-*")
	alvos, _ := LerAlvos("", []string{"m1", "m2:2222", "fora"}, "ana")
	o.Paralelo = 1
	rel := Disparar(context.Background(), alvos, o)
	if rel.Falhas() != 1 || rel.Resultados[2].Erro == "" || rel.Resultados[2].Limpeza != "nada foi gravado na máquina" {
		t.Fatalf("resultados: %+v", rel.Resultados)
	}
	for i, r := range rel.Resultados[:2] {
		if r.Erro != "" || r.Limpeza != limpezaOK || len(r.Arquivos) != 2 || r.Binario == "" || r.SO != "linux" {
			t.Fatalf("máquina %d: %+v", i, r)
		}
		b, _ := os.ReadFile(r.Pacote)
		if !strings.Contains(string(b), "Ana (ana@estacao), por ssh, como ana") {
			t.Errorf("quem disparou não chegou à coleta: %q", b)
		}
		if _, err := os.Stat(r.PastaRemota); !os.IsNotExist(err) {
			t.Errorf("a pasta temporária %s ficou na máquina", r.PastaRemota)
		}
	}
	if rel.Resultados[0].PastaLocal == rel.Resultados[1].PastaLocal {
		t.Error("duas máquinas na mesma pasta local")
	}
	// coleta que falha: o erro traz a saída e a pasta é apagada do mesmo jeito
	o.Args = []string{"-caso", "FALHA"}
	rel = Disparar(context.Background(), alvos[:1], o)
	r := rel.Resultados[0]
	if !strings.Contains(r.Erro, "sem espaço") || r.Limpeza != limpezaOK {
		t.Errorf("falha: %+v", r)
	}
	if depois, _ := filepath.Glob("/var/tmp/.pentefino-*"); len(depois) != len(antes) {
		t.Errorf("sobrou pasta temporária: %v", depois)
	}
	if nome, err := rel.Gravar(o.Saida); err != nil || !strings.Contains(filepath.Base(nome), "remoto_") {
		t.Errorf("relatório: %v", err)
	}
}
