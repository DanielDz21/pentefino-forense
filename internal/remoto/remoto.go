package remoto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Opcoes descreve um disparo.
type Opcoes struct {
	Credenciais Credenciais
	// Binario devolve o caminho local do triagem para o sistema e a arquitetura da máquina.
	Binario func(so, arq string) (string, error)
	// Args são os argumentos de "coletar", sem -saida (a pasta remota é escolhida aqui).
	Args      []string
	Saida     string        // pasta local onde ficam os pacotes, uma subpasta por máquina
	Paralelo  int           // máquinas ao mesmo tempo; padrão 5
	Limite    time.Duration // por máquina; padrão 2h
	Elevar    bool          // Linux: executa com sudo -n quando o usuário não é root
	Operador  string        // quem disparou; vai para a custódia de cada coleta
	Progresso func(alvo, formato string, args ...any)

	conectar func(ctx context.Context, a Alvo, cr Credenciais) (sessao, error) // para teste
}

// Arquivo é um arquivo trazido da máquina.
type Arquivo struct {
	Nome   string `json:"nome"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// Resultado é o que aconteceu em uma máquina.
type Resultado struct {
	Alvo        string    `json:"alvo"`
	Identidade  string    `json:"identidade_da_maquina,omitempty"`
	SO          string    `json:"sistema,omitempty"`
	Arquitetura string    `json:"arquitetura,omitempty"`
	Privilegio  string    `json:"privilegio,omitempty"`
	Inicio      time.Time `json:"inicio_utc"`
	Fim         time.Time `json:"fim_utc"`
	PastaRemota string    `json:"pasta_remota,omitempty"`
	Binario     string    `json:"sha256_binario_enviado,omitempty"`
	PastaLocal  string    `json:"pasta_local,omitempty"`
	Pacote      string    `json:"pacote,omitempty"`
	Arquivos    []Arquivo `json:"arquivos,omitempty"`
	Limpeza     string    `json:"limpeza"`
	Erro        string    `json:"erro,omitempty"`
}

// Relatorio reúne o disparo inteiro; é gravado em remoto_<data>.json.
type Relatorio struct {
	Operador   string      `json:"disparado_por"`
	Comando    []string    `json:"argumentos_da_coleta"`
	Inicio     time.Time   `json:"inicio_utc"`
	Fim        time.Time   `json:"fim_utc"`
	Resultados []Resultado `json:"maquinas"`
}

// Falhas conta as máquinas em que a coleta ou a limpeza não terminou bem.
func (r Relatorio) Falhas() int {
	n := 0
	for _, m := range r.Resultados {
		if m.Erro != "" || m.Limpeza != limpezaOK {
			n++
		}
	}
	return n
}

const limpezaOK = "pasta temporária apagada e conferida"

// Disparar coleta em todas as máquinas, em paralelo, e devolve o relatório.
func Disparar(ctx context.Context, alvos []Alvo, o Opcoes) Relatorio {
	if o.Paralelo <= 0 {
		o.Paralelo = 5
	}
	if o.Limite <= 0 {
		o.Limite = 2 * time.Hour
	}
	if o.Progresso == nil {
		o.Progresso = func(string, string, ...any) {}
	}
	if o.conectar == nil {
		o.conectar = func(ctx context.Context, a Alvo, cr Credenciais) (sessao, error) {
			if a.Transporte == "winrm" {
				return conectarWinRM(ctx, a, cr)
			}
			return conectarSSH(ctx, a, cr)
		}
	}
	rel := Relatorio{Operador: o.Operador, Comando: o.Args, Inicio: time.Now().UTC(), Resultados: make([]Resultado, len(alvos))}
	vagas := make(chan struct{}, o.Paralelo)
	var wg sync.WaitGroup
	for i, a := range alvos {
		wg.Add(1)
		go func(i int, a Alvo) {
			defer wg.Done()
			vagas <- struct{}{}
			defer func() { <-vagas }()
			c, cancelar := context.WithTimeout(ctx, o.Limite)
			defer cancelar()
			rel.Resultados[i] = coletarEm(c, a, o)
		}(i, a)
	}
	wg.Wait()
	rel.Fim = time.Now().UTC()
	return rel
}

func coletarEm(ctx context.Context, a Alvo, o Opcoes) (r Resultado) {
	r = Resultado{Alvo: a.String(), Inicio: time.Now().UTC(), Limpeza: "nada foi gravado na máquina"}
	log := func(f string, args ...any) { o.Progresso(a.Rotulo(), f, args...) }
	falha := func(etapa string, err error) Resultado {
		r.Erro = etapa + ": " + err.Error()
		log("FALHOU: %s", r.Erro)
		return r
	}
	defer func() { r.Fim = time.Now().UTC() }()

	log("conectando (%s)", a.Transporte)
	s, err := o.conectar(ctx, a, o.Credenciais)
	if err != nil {
		return falha("conexão", err)
	}
	defer s.fechar()
	r.Identidade = s.identidade()
	rodar := func(cmd string) (string, error) {
		var out bytes.Buffer
		err := s.executar(ctx, cmd, nil, &out, nil)
		return strings.TrimSpace(out.String()), err
	}

	saida, err := rodar(sondagem)
	if err != nil && saida == "" {
		return falha("identificação do sistema", err)
	}
	p, arq, root, err := identificar(saida)
	if err != nil {
		return falha("identificação do sistema", err)
	}
	r.SO, r.Arquitetura = p.so(), arq
	elevar := false
	switch {
	case p.so() == "windows":
		r.Privilegio = "sessão remota do Windows"
	case root:
		r.Privilegio = "root"
	case o.Elevar:
		if _, err := rodar("sudo -n true"); err != nil {
			return falha("privilégio", errors.New("sudo sem senha não está disponível para este usuário (sem -sudo a coleta roda sem privilégio e fica parcial)"))
		}
		elevar, r.Privilegio = true, "sudo"
	default:
		r.Privilegio = "sem privilégio (coleta parcial)"
	}
	local, err := o.Binario(p.so(), arq)
	if err != nil {
		return falha("binário", err)
	}
	somaLocal, _, err := somaArquivo(local)
	if err != nil {
		return falha("binário", err)
	}

	pasta, err := rodar(p.criarPasta())
	if err != nil || pasta == "" || strings.ContainsAny(pasta, "\r\n'") {
		return falha("pasta temporária", fmt.Errorf("não foi possível criar (%v) %q", err, pasta))
	}
	r.PastaRemota = pasta
	// Daqui em diante há algo na máquina: a limpeza roda sempre, mesmo se o
	// disparo for interrompido.
	defer func() {
		c, cancelar := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancelar()
		var out bytes.Buffer
		err := s.executar(c, p.apagar(pasta), nil, &out, nil)
		if err == nil && strings.TrimSpace(out.String()) == "apagado" {
			r.Limpeza = limpezaOK
			log("limpeza: %s apagada", pasta)
			return
		}
		r.Limpeza = fmt.Sprintf("NÃO CONFIRMADA: apague %s na máquina (%v)", pasta, err)
		log("limpeza %s", r.Limpeza)
	}()

	bin := p.juntar(pasta, p.nomeBinario())
	log("enviando o coletor (%s/%s)", p.so(), arq)
	f, err := os.Open(local)
	if err != nil {
		return falha("binário", err)
	}
	err = s.executar(ctx, p.gravar(bin), f, io.Discard, nil)
	f.Close()
	if err != nil {
		return falha("envio do coletor", err)
	}
	if got, err := rodar(p.sha256(bin)); err != nil || got != somaLocal {
		return falha("envio do coletor", fmt.Errorf("o SHA-256 do coletor na máquina (%s) difere do enviado (%s)", got, somaLocal))
	}
	r.Binario = somaLocal

	dirSaida := p.juntar(pasta, "saida")
	args := append([]string{"coletar"}, o.Args...)
	args = append(args, "-saida", dirSaida, "-analisar=false", "-disparado-por", fmt.Sprintf("%s, por %s, como %s", o.Operador, a.Transporte, a.Usuario))
	log("coletando")
	var cauda caudaTexto
	if err := s.executar(ctx, p.executar(bin, args, elevar), nil, &cauda, nil); err != nil {
		return falha("coleta", fmt.Errorf("%v; fim da saída: %s", err, cauda.String()))
	}

	if elevar {
		// a coleta com sudo grava como root; passa o resultado ao usuário da sessão para a retirada
		if _, err := rodar(`sudo -n chown -R "$(id -u)" ` + aspas(dirSaida)); err != nil {
			return falha("retirada", err)
		}
	}
	lista, err := rodar(p.listar(dirSaida))
	if err != nil {
		return falha("listagem do resultado", err)
	}
	r.PastaLocal = filepath.Join(o.Saida, nomeSeguro(a.Rotulo()))
	if err := os.MkdirAll(r.PastaLocal, 0o750); err != nil {
		return falha("pasta local", err)
	}
	for _, nome := range strings.Fields(strings.ReplaceAll(lista, "\r", "")) {
		if nome != filepath.Base(nome) || strings.ContainsAny(nome, `/\`) || strings.HasPrefix(nome, ".") {
			return falha("retirada", fmt.Errorf("nome de arquivo inesperado na máquina: %q", nome))
		}
		arqRemoto := p.juntar(dirSaida, nome)
		somaRemota, err := rodar(p.sha256(arqRemoto))
		if err != nil {
			return falha("retirada de "+nome, err)
		}
		destino := filepath.Join(r.PastaLocal, nome)
		out, err := os.OpenFile(destino, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
		if err != nil {
			return falha("retirada de "+nome, err)
		}
		h := sha256.New()
		conta := &contador{}
		err = s.executar(ctx, p.ler(arqRemoto), nil, io.MultiWriter(out, h, conta), nil)
		if e := out.Close(); err == nil {
			err = e
		}
		soma := hex.EncodeToString(h.Sum(nil))
		if err == nil && soma != somaRemota {
			err = fmt.Errorf("o SHA-256 recebido (%s) difere do calculado na máquina (%s)", soma, somaRemota)
		}
		if err != nil {
			os.Remove(destino)
			return falha("retirada de "+nome, err)
		}
		r.Arquivos = append(r.Arquivos, Arquivo{Nome: nome, Bytes: conta.n, SHA256: soma})
		if strings.HasSuffix(nome, ".zip") || strings.HasSuffix(nome, ".zip.age") {
			r.Pacote = destino
		}
	}
	if r.Pacote == "" {
		return falha("retirada", errors.New("a coleta não deixou pacote na máquina"))
	}
	log("pacote recebido e conferido: %s", filepath.Base(r.Pacote))
	return r
}

type contador struct{ n int64 }

func (c *contador) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }

func somaArquivo(caminho string) (string, int64, error) {
	f, err := os.Open(caminho)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

func nomeSeguro(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '.' || r == '-' || r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return r
		}
		return '_'
	}, s)
}

// Gravar escreve o relatório do disparo na pasta de saída.
func (r Relatorio) Gravar(pasta string) (string, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	nome := filepath.Join(pasta, "remoto_"+r.Inicio.Format("20060102T150405Z")+".json")
	return nome, os.WriteFile(nome, append(b, '\n'), 0o640)
}
