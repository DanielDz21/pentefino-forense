package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/assinatura"
	"github.com/DanielDz21/pentefino-forense/internal/cifra"
	"github.com/DanielDz21/pentefino-forense/internal/remoto"
)

// cmdRemoto dispara a coleta em várias máquinas e traz os pacotes.
func cmdRemoto(args []string) error {
	fs := flag.NewFlagSet("remoto", flag.ExitOnError)
	caso := fs.String("caso", "", "identificador do caso/incidente (obrigatório)")
	responsavel := fs.String("responsavel", "", "nome de quem dispara a coleta (obrigatório)")
	perfil := fs.String("perfil", "rapido", "perfil da coleta em cada máquina")
	obs := fs.String("obs", "", "observações para a cadeia de custódia")
	cifrar := fs.String("cifrar", "", "chave pública de cifragem (age1... ou arquivo): o pacote já sai cifrado de cada máquina")
	chave := fs.String("chave", "", "chave privada de assinatura: cada pacote é assinado nesta estação ao chegar (não vai para as máquinas)")
	tsa := fs.String("tsa", "", "URL de carimbo do tempo para a assinatura (\"padrao\")")
	saida := fs.String("saida", ".", "pasta local dos pacotes, uma subpasta por máquina")
	arqAlvos := fs.String("alvos", "", "arquivo com as máquinas, uma por linha: [ssh://|winrm://][usuario@]maquina[:porta]")
	usuario := fs.String("usuario", "", "usuário padrão das máquinas que não trazem usuario@")
	chaveSSH := fs.String("chave-ssh", "", "chave privada SSH (padrão: agente SSH e ~/.ssh/id_*)")
	hosts := fs.String("hosts-conhecidos", "", "arquivo known_hosts (padrão: ~/.ssh/known_hosts)")
	aceitar := fs.Bool("aceitar-chave-nova", false, "aceita e registra a chave SSH de máquina ainda desconhecida (chave que mudou é sempre recusada)")
	sudo := fs.Bool("sudo", false, "Linux: executa a coleta com sudo -n quando o usuário não é root")
	paralelo := fs.Int("paralelo", 5, "máquinas ao mesmo tempo")
	limite := fs.Duration("limite", 2*time.Hour, "tempo limite por máquina")
	binarios := fs.String("binarios", "", "pasta com os binários do triagem para as máquinas (pentefino_linux_amd64, pentefino_windows_amd64.exe...); padrão: a pasta deste executável")
	inseguro := fs.Bool("winrm-sem-validar-certificado", false, "WinRM: não valida o certificado TLS da máquina (só laboratório)")
	impressao := fs.String("winrm-impressao", "", "WinRM: SHA-256 do certificado TLS esperado da máquina (para certificado autoassinado)")
	var pos []string
	for len(args) > 0 {
		_ = fs.Parse(args)
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if *caso == "" || *responsavel == "" || (len(pos) == 0 && *arqAlvos == "") {
		return fmt.Errorf("uso: pentefino remoto -caso <id> -responsavel <nome> [-perfil ...] [-alvos arquivo] [usuario@maquina ...]\n" +
			"A senha, quando usada, vem da variável de ambiente PENTEFINO_SENHA")
	}
	alvos, err := remoto.LerAlvos(*arqAlvos, pos, *usuario)
	if err != nil {
		return err
	}
	coleta := []string{"-caso", *caso, "-responsavel", *responsavel, "-perfil", *perfil}
	if *obs != "" {
		coleta = append(coleta, "-obs", *obs)
	}
	if *cifrar != "" {
		if *chave != "" {
			return fmt.Errorf("-chave não combina com -cifrar: a assinatura é do pacote em claro, que não chega a esta estação; decifre e use \"pentefino assinar\"")
		}
		_, chaves, err := cifra.Destinatarios(*cifrar)
		if err != nil {
			return err
		}
		// vai o texto da chave pública, não o arquivo: nada além do binário é levado
		coleta = append(coleta, "-cifrar", strings.Join(chaves, ","))
	}
	if err := os.MkdirAll(*saida, 0o750); err != nil {
		return err
	}
	operador := *responsavel
	if u, err := user.Current(); err == nil {
		h, _ := os.Hostname()
		operador = fmt.Sprintf("%s (%s@%s)", *responsavel, u.Username, h)
	}
	var mu sync.Mutex
	o := remoto.Opcoes{
		Credenciais: remoto.Credenciais{ChaveSSH: *chaveSSH, Senha: os.Getenv("PENTEFINO_SENHA"), HostsConhecidos: *hosts, AceitarNova: *aceitar, Inseguro: *inseguro, ImpressaoTLS: *impressao},
		Binario:     func(so, arq string) (string, error) { return binarioPara(*binarios, so, arq) },
		Args:        coleta, Saida: *saida, Paralelo: *paralelo, Limite: *limite, Elevar: *sudo, Operador: operador,
		Progresso: func(alvo, f string, a ...any) {
			mu.Lock()
			defer mu.Unlock()
			fmt.Printf("%s [%s] %s\n", time.Now().UTC().Format("15:04:05Z"), alvo, fmt.Sprintf(f, a...))
		},
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fmt.Printf("disparando em %d máquina(s), %d por vez | caso %s | perfil %s\n", len(alvos), *paralelo, *caso, *perfil)
	rel := remoto.Disparar(ctx, alvos, o)

	if *chave != "" {
		priv, err := assinatura.LerPrivada(*chave)
		if err != nil {
			return err
		}
		for _, m := range rel.Resultados {
			if m.Pacote != "" {
				if err := sign(m.Pacote, priv, *responsavel, *tsa); err != nil {
					fmt.Fprintf(os.Stderr, "assinatura de %s: %v\n", m.Pacote, err)
				}
			}
		}
	}
	nome, err := rel.Gravar(*saida)
	if err != nil {
		return err
	}
	fmt.Println()
	for _, m := range rel.Resultados {
		estado := "ok     "
		detalhe := m.Pacote
		if m.Erro != "" {
			estado, detalhe = "FALHOU ", m.Erro
		}
		fmt.Printf("%s %-40s %s\n", estado, m.Alvo, detalhe)
		if m.Limpeza != "" && m.Erro == "" || strings.HasPrefix(m.Limpeza, "NÃO") {
			fmt.Printf("        limpeza: %s\n", m.Limpeza)
		}
	}
	fmt.Printf("\nrelatório do disparo: %s\n", nome)
	if n := rel.Falhas(); n > 0 {
		return fmt.Errorf("%d de %d máquina(s) com falha", n, len(alvos))
	}
	return nil
}

// binarioPara acha o executável do triagem para o sistema da máquina remota.
func binarioPara(pasta, so, arq string) (string, error) {
	eu, _ := os.Executable()
	if pasta == "" && so == runtime.GOOS && arq == runtime.GOARCH && eu != "" {
		return eu, nil
	}
	ext := ""
	if so == "windows" {
		ext = ".exe"
	}
	nome := fmt.Sprintf("pentefino_%s_%s%s", so, arq, ext)
	pastas := []string{pasta}
	if pasta == "" {
		pastas = []string{filepath.Dir(eu), filepath.Join(filepath.Dir(eu), "dist"), "dist"}
	}
	for _, p := range pastas {
		c := filepath.Join(p, nome)
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("não achei %s (gere com ./build.sh ou baixe da release e indique a pasta com -binarios)", nome)
}
