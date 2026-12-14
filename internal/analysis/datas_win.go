package analysis

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/mft"
)

// Datas adulteradas (timestomping, T1070.006).
//
// Cada arquivo do NTFS tem dois jogos de datas na $MFT. O do atributo
// $STANDARD_INFORMATION é o que o Explorer mostra, e qualquer programa pode
// trocá-lo (SetFileTime). O do $FILE_NAME só é gravado pelo próprio Windows,
// ao criar, renomear ou mover o arquivo. Quem quer esconder um programa novo
// entre os antigos troca o primeiro e não alcança o segundo.
//
// A regra exige os dois sinais juntos, porque cada um sozinho é comum:
//   - a criação mostrada é anterior à criação que o Windows gravou no nome
//     (instaladores e cópias que preservam datas também fazem isso);
//   - a criação mostrada cai num segundo exato, sem fração, enquanto a do nome
//     tem fração (o relógio do NTFS conta de 100 em 100 nanossegundos; data
//     redonda costuma vir de ferramenta que escreve a data, não do sistema).
//
// Mesmo com os dois, é indício, não prova: a severidade é média.

const (
	maxDatasAdulteradas = 20
	folgaDatas          = time.Minute
)

// programas e scripts: o que compensa disfarçar.
var reProgramaOuScript = regexp.MustCompile(`(?i)\.(exe|dll|sys|scr|com|pif|cpl|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|jar|py)$`)

// pastas em que instaladores gravam arquivos com a data do pacote.
var reInstaladores = regexp.MustCompile(`(?i)^\\(program files( \(x86\))?|programdata\\package cache|windows\\(installer|winsxs|servicing|softwaredistribution|assembly|microsoft\.net|system32\\driverstore))\\|\\appdata\\local\\(programs|packages|microsoft\\(windowsapps|onedrive|teams|edge))\\|\\node_modules\\|\\site-packages\\|\\\.(git|nuget|vscode|cargo|rustup)\\`)

// DataAdulterada é um arquivo cujas datas mostradas divergem das que o
// Windows gravou.
type DataAdulterada struct {
	Caminho         string
	Mostrada        time.Time // criação no $STANDARD_INFORMATION
	Real            time.Time // criação no $FILE_NAME
	Modificacao     time.Time
	Tamanho         uint64
	Entrada         uint64
	Sequencia       uint16
	CaminhoCompleto bool
}

// datasSuspeitas diz se as datas do registro têm os dois sinais de
// adulteração.
func datasSuspeitas(x mft.Registro) bool {
	if x.Criacao.IsZero() || x.CriacaoNome.IsZero() || x.Criacao.Year() < 1990 {
		return false
	}
	if !x.Criacao.Before(x.CriacaoNome.Add(-folgaDatas)) {
		return false
	}
	return x.Criacao.Nanosecond() == 0 && x.CriacaoNome.Nanosecond() != 0
}

// lerDatasAdulteradas percorre a $MFT da coleta uma vez e devolve os programas
// e scripts em uso com datas suspeitas, do criado mais recentemente ao mais
// antigo, e quantos ficaram de fora do limite.
func lerDatasAdulteradas(c *Coleta, unidade string) (ds []DataAdulterada, total int, err error) {
	f, err := c.AbrirFluxo(arquivoMFTColeta)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	arvore := mft.NovaArvore()
	var cand []mft.Registro
	err = mft.Percorrer(f, func(x mft.Registro) error {
		arvore.Registrar(x)
		if x.EmUso && !x.Diretorio && !x.Extensao && reProgramaOuScript.MatchString(x.Nome) && datasSuspeitas(x) && len(cand) < 100000 {
			cand = append(cand, x)
		}
		return nil
	})
	for _, x := range cand {
		dir, completo := arvore.Caminho(x.Pai, x.SeqPai)
		caminho := dir + `\` + x.Nome
		if reInstaladores.MatchString(caminho) || reRuidoUSN.MatchString(strings.ToLower(caminho)) {
			continue
		}
		ds = append(ds, DataAdulterada{Caminho: unidade + caminho, Mostrada: x.Criacao, Real: x.CriacaoNome, Modificacao: x.Modificacao,
			Tamanho: x.Tamanho, Entrada: x.Entrada, Sequencia: x.Sequencia, CaminhoCompleto: completo})
	}
	sort.SliceStable(ds, func(i, j int) bool { return ds[i].Real.After(ds[j].Real) })
	total = len(ds)
	if len(ds) > maxDatasAdulteradas {
		ds = ds[:maxDatasAdulteradas]
	}
	return ds, total, err
}

// regrasDatasAdulteradas transforma os arquivos com datas suspeitas em achados.
func regrasDatasAdulteradas(c *Coleta, unidade string) ([]Achado, []string) {
	if !c.Existe(arquivoMFTColeta) {
		return nil, nil
	}
	ds, total, err := lerDatasAdulteradas(c, unidade)
	var avisos []string
	if err != nil {
		avisos = append(avisos, fmt.Sprintf("$MFT lida só em parte na busca por datas adulteradas: %v", err))
	}
	const f = "2006-01-02 15:04:05.000Z"
	var as []Achado
	for _, d := range ds {
		anos := d.Real.Sub(d.Mostrada)
		a := novo("win.evasao.datas_adulteradas", Media, "evasao", "T1070.006",
			"Datas possivelmente adulteradas: "+baseNome(d.Caminho),
			"A data de criação que o Windows mostra para este arquivo ("+d.Mostrada.Format("2006-01-02")+") é "+duracaoPorExtenso(anos)+" anterior à data em que o sistema de arquivos registrou a criação dele ("+d.Real.Format("2006-01-02")+"), e cai num segundo exato, o que é típico de data escrita por ferramenta. Invasores trocam as datas de um programa para ele parecer antigo e escapar de buscas por arquivos recentes. Cópias que preservam datas e alguns instaladores produzem o mesmo efeito.",
			"Trate a data do sistema de arquivos como a verdadeira ao montar a linha do tempo. Verifique o que o arquivo é (hash, assinatura digital) e o que aconteceu na máquina perto de "+d.Real.Format("2006-01-02 15:04")+" UTC.").
			com(arquivoMFTColeta, fmt.Sprintf("%s (registro %d-%d): criação mostrada ($STANDARD_INFORMATION) %s; criação gravada pelo sistema ($FILE_NAME) %s; modificação %s; %d bytes",
				d.Caminho, d.Entrada, d.Sequencia, d.Mostrada.Format(f), d.Real.Format(f), d.Modificacao.Format(f), d.Tamanho))
		if d.CaminhoCompleto {
			a = a.arq(d.Caminho)
		}
		as = append(as, a.em(d.Real).chave("datas|"+strings.ToLower(d.Caminho)))
	}
	if total > len(ds) {
		avisos = append(avisos, fmt.Sprintf("Datas possivelmente adulteradas: %d arquivos têm os sinais; o relatório mostra os %d criados mais recentemente.", total, len(ds)))
	}
	return as, avisos
}

// duracaoPorExtenso descreve uma diferença de datas em anos, meses, dias ou horas.
func duracaoPorExtenso(d time.Duration) string {
	plural := func(n int, um, varios string) string {
		if n == 1 {
			return "1 " + um
		}
		return fmt.Sprintf("%d %s", n, varios)
	}
	dias := int(d.Hours() / 24)
	switch {
	case dias >= 365:
		return plural(dias/365, "ano", "anos")
	case dias >= 60:
		return plural(dias/30, "mês", "meses")
	case dias >= 1:
		return plural(dias, "dia", "dias")
	case d >= time.Hour:
		return plural(int(d.Hours()), "hora", "horas")
	}
	return plural(int(d.Minutes()), "minuto", "minutos")
}
