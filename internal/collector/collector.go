// Package collector define os artefatos de triagem e executa a coleta
// respeitando a ordem de volatilidade (RFC 3227 / NIST SP 800-86).
package collector

import (
	"context"
	"fmt"
	"io"
	"time"
)

// Ordem de volatilidade: quanto menor, mais volátil e mais cedo é coletado.
const (
	OrdemRAM          = 5  // memória física (ferramenta externa, opcional)
	OrdemMemoria      = 10 // processos, conexões, sessões
	OrdemRede         = 20 // tabelas de rede, ARP, cache DNS
	OrdemSistema      = 30 // estado do sistema, usuários, montagens
	OrdemPersistencia = 40 // serviços, tarefas agendadas, autostart
	OrdemLogs         = 50 // logs e históricos
	OrdemArquivos     = 60 // cópia de arquivos e varreduras de disco
)

// Profile define a abrangência da coleta.
type Profile int

const (
	// Rapido coleta o essencial para decidir sobre contenção (minutos).
	Rapido Profile = iota
	// Completo acrescenta logs inteiros, hives do registro e varreduras de disco.
	Completo
)

func (p Profile) String() string {
	if p == Completo {
		return "completo"
	}
	return "rapido"
}

// FuncCollector é um coletor nativo (sem depender de ferramentas do sistema).
type FuncCollector func(ctx context.Context, env Env, w io.Writer) error

// Artifact descreve um item de triagem. Exatamente um entre Cmd, Paths,
// Func ou Export deve ser preenchido.
type Artifact struct {
	ID          string
	Description string
	Category    string
	Order       int
	Profile     Profile // perfil mínimo em que o artefato é coletado
	NeedsAdmin  bool

	// Cmd executa um comando e grava a saída padrão em Output.
	Cmd []string
	// Paths copia arquivos que casam com os padrões glob (preservando o caminho original).
	Paths []string
	// Shadow copia arquivos bloqueados pelo Windows a partir de uma cópia de sombra
	// (VSS) temporária. Padrões relativos à raiz da unidade do sistema; "*" vale
	// por um nível de pasta. Ex.: `Users\*\NTUSER.DAT`.
	Shadow []string
	// NTFS copia arquivos lidos direto do volume do sistema em modo bruto, inclusive
	// metarquivos e streams nomeados. Ex.: `\$Extend\$UsnJrnl:$J`, `\Users\*\NTUSER.DAT`.
	NTFS []string
	// SkipLeadingSparse omite o trecho esparso do início (útil no $UsnJrnl:$J).
	SkipLeadingSparse bool
	// Func executa um coletor nativo e grava a saída em Output.
	Func FuncCollector
	// Export executa um comando que grava ele mesmo o arquivo em Output
	// (ex.: wevtutil epl, reg save). {OUT} no comando é substituído pelo destino.
	Export []string

	// Native é o nome do coletor nativo usado em Func (ex.: "varrer_pastas").
	Native string

	// MaxFileSize, se > 0, substitui o limite global por arquivo copiado (bytes).
	MaxFileSize int64

	Output  string // caminho relativo de saída (Cmd, Func, Export)
	Timeout time.Duration
}

// Env carrega parâmetros de execução para os coletores.
type Env struct {
	OS          string
	Profile     Profile
	Privileged  bool
	MaxFileSize int64  // bytes; arquivos maiores são ignorados na cópia e no hash
	OutDir      string // pasta da própria coleta, excluída das varreduras
	// Raiz, quando preenchida, é a pasta onde está montado o disco a coletar
	// (máquina desligada ou imagem); OS passa a ser o sistema do disco.
	Raiz string
	// Cenario, quando preenchido, escolhe os artefatos no lugar de Profile.
	Cenario *PerfilCenario
}

// PhaseName devolve o nome legível da fase de coleta.
func PhaseName(order int) string {
	switch order {
	case OrdemRAM:
		return "0. Memória RAM"
	case OrdemMemoria:
		return "1. Memória e processos"
	case OrdemRede:
		return "2. Rede"
	case OrdemSistema:
		return "3. Sistema e contas"
	case OrdemPersistencia:
		return "4. Persistência"
	case OrdemLogs:
		return "5. Logs e execução"
	case OrdemArquivos:
		return "6. Arquivos e registro"
	}
	return fmt.Sprint(order)
}
