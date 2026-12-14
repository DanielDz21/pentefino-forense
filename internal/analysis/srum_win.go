package analysis

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/srum"
)

// Uso de rede por programa, lido do SRUM (SRUDB.dat).
//
// O Windows anota, mais ou menos de hora em hora, quantos bytes cada programa
// enviou e recebeu, e guarda isso por 30 a 60 dias. É a única fonte da
// máquina que responde "quanto saiu, e por qual programa" depois do fato. O
// que ela não diz: para onde foram os dados nem quais eram.

const (
	sufixoSRUM             = "/sru/srudb.dat"
	maxProgramasNoResumo   = 15
	envioSuspeitoMinimo    = 100 << 20 // programa em pasta temporária ou pública: total enviado
	envioFerramentaMinimo  = 20 << 20  // ferramenta de transferência: total enviado
	envioVolumosoNaAmostra = 2 << 30   // qualquer programa: enviado numa única amostra (cerca de 1 h)
	envioNaLinhaDoTempo    = 100 << 20 // amostra que entra na linha do tempo
	razaoEnvioRecebimento  = 3         // envio volumoso: enviou pelo menos 3 vezes o que recebeu
)

// pastas em que um programa instalado não costuma ficar.
var rePastaDeEnvioSuspeita = regexp.MustCompile(`(?i)\\(appdata\\local\\temp|windows\\temp|users\\public|downloads|\$recycle\.bin|perflogs)\\`)

// programas feitos para copiar dados para fora, comuns em vazamentos.
var reFerramentaDeEnvio = regexp.MustCompile(`(?i)(^|\\)(rclone|megasync|megacmd|megaclient|megatools|mega-[a-z]+|restic|croc|ngrok|chisel|plink|pscp|psftp|winscp|filezilla|freefilesync|goodsync|cyberduck|duck|azcopy|s3browser|s5cmd|gsutil|ftp|tftp|curl|wget|bitsadmin|certutil)(\.exe)?$`)

var reDispositivo = regexp.MustCompile(`(?i)^\\device\\harddiskvolume\d+`)

// ProgramaRede é o total de um programa no período guardado pelo SRUM.
type ProgramaRede struct {
	Programa      string    `json:"programa"`
	Tipo          string    `json:"tipo,omitempty"`
	Usuarios      []string  `json:"usuarios_sid,omitempty"`
	Enviados      int64     `json:"bytes_enviados"`
	Recebidos     int64     `json:"bytes_recebidos"`
	Primeiro      time.Time `json:"primeira_amostra_utc"`
	Ultimo        time.Time `json:"ultima_amostra_utc"`
	Amostras      int       `json:"amostras"`
	MaiorEnvio    int64     `json:"maior_envio_numa_amostra"`
	QuandoMaior   time.Time `json:"quando_maior_envio_utc"`
	PastaSuspeita bool      `json:"pasta_suspeita,omitempty"`
}

// EnviadosLegivel e RecebidosLegivel servem ao relatório.
func (p ProgramaRede) EnviadosLegivel() string  { return tamanhoLegivel(p.Enviados) }
func (p ProgramaRede) RecebidosLegivel() string { return tamanhoLegivel(p.Recebidos) }

// MaiorEnvioLegivel serve ao relatório.
func (p ProgramaRede) MaiorEnvioLegivel() string { return tamanhoLegivel(p.MaiorEnvio) }

// UsoDeRede resume a tabela de uso de rede do SRUM.
type UsoDeRede struct {
	Arquivo   string         `json:"arquivo"`
	Amostras  int            `json:"amostras"`
	Inicio    time.Time      `json:"inicio_utc"`
	Fim       time.Time      `json:"fim_utc"`
	Enviados  int64          `json:"bytes_enviados"`
	Recebidos int64          `json:"bytes_recebidos"`
	Programas []ProgramaRede `json:"programas_que_mais_enviaram,omitempty"`
	Total     int            `json:"programas_distintos"`
	Sujo      bool           `json:"banco_nao_fechado,omitempty"`
}

func (u UsoDeRede) EnviadosLegivel() string  { return tamanhoLegivel(u.Enviados) }
func (u UsoDeRede) RecebidosLegivel() string { return tamanhoLegivel(u.Recebidos) }

// tamanhoLegivel escreve uma quantidade de bytes em B, KB, MB, GB ou TB, com
// vírgula decimal.
func tamanhoLegivel(n int64) string {
	if n < 0 {
		n = 0
	}
	un := []string{"B", "KB", "MB", "GB", "TB"}
	v, i := float64(n), 0
	for v >= 1024 && i < len(un)-1 {
		v /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d B", n)
	}
	casas := 1
	if v >= 100 {
		casas = 0
	}
	return strings.Replace(fmt.Sprintf("%.*f", casas, v), ".", ",", 1) + " " + un[i]
}

// caminhoSRUM tira o prefixo do dispositivo: o SRUM guarda
// \device\harddiskvolume3\users\..., sem a letra da unidade.
func caminhoSRUM(p string) string { return reDispositivo.ReplaceAllString(p, "") }

// artefatosSRUM lê o SRUDB.dat da coleta, resume o uso de rede e aponta
// envios que merecem atenção.
func artefatosSRUM(c *Coleta, res *ArtefatosWindows) ([]Achado, []Evento, []string) {
	arq := ""
	for _, e := range c.Manifest.Entries {
		if e.File != "" && e.Status != "falha" && strings.HasSuffix(strings.ToLower(e.File), sufixoSRUM) {
			arq = e.File
			break
		}
	}
	if arq == "" {
		return nil, nil, nil
	}
	r, tam, fechar, err := c.AbrirAleatorio(arq)
	if err != nil {
		return nil, nil, []string{fmt.Sprintf("SRUM %s não pôde ser aberto: %v", arq, err)}
	}
	defer fechar()
	d, err := srum.Ler(r, tam)
	var avisos []string
	if err != nil {
		avisos = append(avisos, fmt.Sprintf("SRUM %s lido só em parte: %v", arq, err))
	}
	if d == nil || len(d.Rede) == 0 {
		return nil, nil, avisos
	}
	if d.Sujo {
		avisos = append(avisos, "O SRUDB.dat não estava fechado quando foi copiado: as amostras mais recentes de uso de rede (até cerca de uma hora antes da coleta) podem estar só nos logs de transação e não aparecem.")
	}
	res.AmostrasRede = d.Rede
	u, as, linha := resumirRede(d.Rede, arq)
	u.Sujo = d.Sujo
	res.Rede = u
	return as, linha, avisos
}

// resumirRede soma as amostras por programa e aplica as regras de envio.
func resumirRede(amostras []srum.UsoRede, arq string) (*UsoDeRede, []Achado, []Evento) {
	u := &UsoDeRede{Arquivo: arq, Amostras: len(amostras)}
	type acum struct {
		ProgramaRede
		usuarios map[string]bool
	}
	progs := map[string]*acum{}
	var linha []Evento
	for _, x := range amostras {
		if !x.Horario.IsZero() {
			if u.Inicio.IsZero() || x.Horario.Before(u.Inicio) {
				u.Inicio = x.Horario
			}
			if x.Horario.After(u.Fim) {
				u.Fim = x.Horario
			}
		}
		u.Enviados += x.Enviados
		u.Recebidos += x.Recebidos
		nome := caminhoSRUM(x.Programa)
		k := strings.ToLower(nome)
		p := progs[k]
		if p == nil {
			p = &acum{ProgramaRede: ProgramaRede{Programa: nome, Tipo: x.TipoPrograma, Primeiro: x.Horario,
				PastaSuspeita: x.TipoPrograma == "programa" && rePastaDeEnvioSuspeita.MatchString(nome) && !reAtualizacaoMS.MatchString(strings.ToLower(baseNome(nome)))},
				usuarios: map[string]bool{}}
			progs[k] = p
		}
		p.Enviados += x.Enviados
		p.Recebidos += x.Recebidos
		p.Amostras++
		if x.Usuario != "" {
			p.usuarios[x.Usuario] = true
		}
		if x.Horario.Before(p.Primeiro) {
			p.Primeiro = x.Horario
		}
		if x.Horario.After(p.Ultimo) {
			p.Ultimo = x.Horario
		}
		if x.Enviados > p.MaiorEnvio {
			p.MaiorEnvio, p.QuandoMaior = x.Enviados, x.Horario
		}
		if x.Enviados >= envioNaLinhaDoTempo && !x.Horario.IsZero() {
			linha = append(linha, Evento{Horario: x.Horario, Fonte: "SRUM", Tipo: "envio pela rede",
				Descricao: resumir(fmt.Sprintf("%s enviou %s e recebeu %s na amostra que termina neste horário", nome, tamanhoLegivel(x.Enviados), tamanhoLegivel(x.Recebidos)), 400), Arquivo: arq})
		}
	}
	todos := make([]ProgramaRede, 0, len(progs))
	for _, p := range progs {
		for s := range p.usuarios {
			p.Usuarios = append(p.Usuarios, s)
		}
		sort.Strings(p.Usuarios)
		todos = append(todos, p.ProgramaRede)
	}
	sort.Slice(todos, func(i, j int) bool {
		if todos[i].Enviados != todos[j].Enviados {
			return todos[i].Enviados > todos[j].Enviados
		}
		return todos[i].Programa < todos[j].Programa
	})
	u.Total = len(todos)
	u.Programas = todos
	if len(u.Programas) > maxProgramasNoResumo {
		u.Programas = u.Programas[:maxProgramasNoResumo]
	}

	const f = "2006-01-02 15:04Z"
	var as []Achado
	for _, p := range todos {
		if p.Tipo != "programa" {
			continue
		}
		evid := fmt.Sprintf("%s: %s enviados e %s recebidos em %d amostra(s), de %s a %s; maior envio numa amostra: %s, na que termina em %s",
			p.Programa, tamanhoLegivel(p.Enviados), tamanhoLegivel(p.Recebidos), p.Amostras, p.Primeiro.Format(f), p.Ultimo.Format(f), tamanhoLegivel(p.MaiorEnvio), p.QuandoMaior.Format(f))
		limite := "Cada amostra do SRUM cobre cerca de uma hora. O registro diz quanto saiu e por qual programa, não para onde nem o quê."
		chave := "srum|" + strings.ToLower(p.Programa)
		switch {
		case reFerramentaDeEnvio.MatchString(p.Programa) && p.Enviados >= envioFerramentaMinimo && !caminhoDoSistemaSRUM(p.Programa, "curl", "ftp", "tftp", "bitsadmin", "certutil"):
			as = append(as, novo("win.srum.ferramenta_de_transferencia", Alta, "exfiltracao", "T1567",
				fmt.Sprintf("Ferramenta de transferência enviou %s pela rede: %s", tamanhoLegivel(p.Enviados), baseNome(p.Programa)),
				"O monitor de uso de recursos do Windows (SRUM) registra este programa enviando dados pela rede. Ele é feito para copiar arquivos entre máquinas ou para serviços de nuvem, e aparece com frequência em vazamentos de dados. Também é ferramenta comum de administradores e de backup. "+limite,
				"Confirme com a equipe de TI se o uso é conhecido. Se não for, procure a configuração do programa (destinos e credenciais salvos), cruze o horário com os logs do firewall ou do proxy para achar o destino, e trate o volume enviado como possível vazamento.").
				com(arq, evid).em(p.QuandoMaior).chave(chave))
		case p.PastaSuspeita && p.Enviados >= envioSuspeitoMinimo:
			as = append(as, novo("win.srum.envio_de_pasta_suspeita", Alta, "exfiltracao", "T1041",
				fmt.Sprintf("Programa em pasta temporária ou pública enviou %s pela rede: %s", tamanhoLegivel(p.Enviados), baseNome(p.Programa)),
				"O monitor de uso de recursos do Windows (SRUM) registra um programa que roda de uma pasta temporária, pública ou de downloads enviando um volume grande de dados. Programa instalado não costuma ficar nessas pastas; ferramenta trazida por invasor, sim. "+limite,
				"Identifique o programa (hash, assinatura, quando chegou à máquina) e cruze o horário com os logs do firewall ou do proxy para achar o destino. Trate o volume enviado como possível vazamento até prova em contrário.").
				com(arq, evid).arq(p.Programa).em(p.QuandoMaior).chave(chave))
		case p.MaiorEnvio >= envioVolumosoNaAmostra && p.MaiorEnvio >= razaoEnvioRecebimento*recebidoNaAmostra(amostras, p):
			as = append(as, novo("win.srum.envio_volumoso", Media, "exfiltracao", "T1048",
				fmt.Sprintf("Envio volumoso pela rede em cerca de uma hora (%s): %s", tamanhoLegivel(p.MaiorEnvio), baseNome(p.Programa)),
				"O monitor de uso de recursos do Windows (SRUM) registra este programa enviando muito mais do que recebeu numa única amostra. Backup, sincronização de arquivos e videoconferência fazem isso todos os dias; retirada de dados também. "+limite,
				"Veja se o programa e o horário combinam com uma rotina conhecida (backup, sincronização). Se não combinarem, cruze com os logs do firewall ou do proxy para achar o destino.").
				com(arq, evid).em(p.QuandoMaior).chave(chave))
		}
	}
	return u, as, linha
}

// caminhoDoSistemaSRUM diz se o programa é um dos utilitários do próprio
// Windows listados, rodando da pasta do sistema: nesses, o nome sozinho não
// basta para um achado de severidade alta.
func caminhoDoSistemaSRUM(p string, nomes ...string) bool {
	l := strings.ToLower(p)
	if !strings.HasPrefix(l, `\windows\system32\`) && !strings.HasPrefix(l, `\windows\syswow64\`) {
		return false
	}
	base := strings.TrimSuffix(baseNome(l), ".exe")
	for _, n := range nomes {
		if base == n {
			return true
		}
	}
	return false
}

// recebidoNaAmostra devolve o que o programa recebeu na amostra do maior envio.
func recebidoNaAmostra(xs []srum.UsoRede, p ProgramaRede) int64 {
	for _, x := range xs {
		if x.Enviados == p.MaiorEnvio && x.Horario.Equal(p.QuandoMaior) && strings.EqualFold(caminhoSRUM(x.Programa), p.Programa) {
			return x.Recebidos
		}
	}
	return 0
}
