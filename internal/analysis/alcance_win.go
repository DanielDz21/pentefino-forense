package analysis

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Alcance de uma cifragem em massa (ransomware, T1486), medido no diário USN.
//
// O diário registra cada renomeação e cada criação ou exclusão de arquivo.
// Um ransomware deixa nele um desenho próprio: em pouco tempo, centenas de
// arquivos de tipos diferentes ganham a mesma extensão nova (renomeados, ou
// recriados com a extensão e o original apagado), e o mesmo arquivo de texto
// (a nota de resgate) aparece em muitas pastas.
//
// O que a medida não vê: cifragem que regrava o arquivo sem trocar o nome (o
// diário coletado guarda criações, exclusões e renomeações) e o que aconteceu
// antes do registro mais antigo do diário, que é circular.

const (
	minArquivosCifrados  = 100              // arquivos com a mesma extensão nova
	minPastasCifradas    = 3                // em pastas diferentes
	minTiposOriginais    = 3                // vindos de tipos diferentes
	minDadosDeUsuario    = 20               // dos quais documentos, imagens, planilhas, bancos...
	janelaCifragem       = time.Hour        // os 100 dentro de uma hora
	minPastasNota        = 10               // nota de resgate: mesmo nome em tantas pastas (com cifragem)
	minPastasNotaSozinha = 20               // sem cifragem medida, exige mais
	margemNota           = 2 * time.Hour    // a nota é criada perto da cifragem
	esperaExclusao       = 10 * time.Minute // original apagado até tanto depois da cópia cifrada
)

// extensões que existem em qualquer máquina: nunca são "a extensão do ransomware".
var reExtComum = regexp.MustCompile(`^\.(tmp|temp|bak|old|log|txt|dat|db|ini|xml|json|html?|css|js|ts|map|md|csv|pdf|docx?|xlsx?|pptx?|od[tsp]|rtf|jpe?g|png|gif|bmp|ico|svg|webp|mp[34]|avi|mkv|mov|wav|zip|rar|7z|gz|tar|cab|iso|exe|dll|sys|msi|msp|mui|lnk|pf|etl|evtx|cat|inf|manifest|mum|nupkg|part|crdownload|download|partial|lock|pyc|class|o|obj|pdb|cache|etag|sqlite|ldb|edb|chk|jrs|pma|new|orig|rej|swp|bin|blf|regtrans-ms|customdestinations-ms|automaticdestinations-ms|\d+)$`)

// tipos de arquivo que guardam o trabalho das pessoas.
var reDadosDeUsuario = regexp.MustCompile(`^\.(docx?|docm|xlsx?|xlsm|pptx?|od[tsp]|rtf|txt|csv|pdf|jpe?g|png|gif|bmp|tiff?|heic|psd|ai|cdr|dwg|mp[34]|avi|mkv|mov|wav|zip|rar|7z|sql|mdb|accdb|dbf|sqlite|bak|pst|ost|eml|msg|xml|json|kdbx|key|pem|pfx|vhdx?|vmdk|qbw|ofx)$`)

var reNota = regexp.MustCompile(`(?i)\.(txt|html?|hta|rtf)$`)

var rePerfilUsuario = regexp.MustCompile(`(?i)\\users\\([^\\]+)\\`)

// ContagemAlcance é um par nome e quantidade (pasta ou tipo de arquivo).
type ContagemAlcance struct {
	Nome     string `json:"nome"`
	Arquivos int    `json:"arquivos"`
}

// AlcanceCifragem resume o que o diário USN mostra de uma cifragem em massa.
type AlcanceCifragem struct {
	Extensao        string            `json:"extensao,omitempty"` // extensão nova dos arquivos cifrados
	Arquivos        int               `json:"arquivos"`
	Pastas          int               `json:"pastas"`
	Inicio          time.Time         `json:"inicio_utc"`
	Fim             time.Time         `json:"fim_utc"`
	Tipos           []ContagemAlcance `json:"tipos_originais,omitempty"`       // os mais atingidos
	PastasAtingidas []ContagemAlcance `json:"pastas_mais_atingidas,omitempty"` // as mais atingidas
	Usuarios        []string          `json:"perfis_de_usuario,omitempty"`
	Exemplos        []string          `json:"exemplos,omitempty"`
	Nota            string            `json:"nota_de_resgate,omitempty"` // nome do arquivo
	CaminhoNota     string            `json:"caminho_da_nota,omitempty"` // uma das cópias
	PastasComNota   int               `json:"pastas_com_a_nota,omitempty"`
	// Verdadeiro quando o diário começa bem antes da cifragem: o início medido
	// é confiável. Falso: o diário pode ter perdido o começo.
	InicioNoDiario bool `json:"inicio_coberto_pelo_diario"`
}

func extMinuscula(nome string) string {
	if i := strings.LastIndexByte(nome, '.'); i > 0 {
		return strings.ToLower(nome[i:])
	}
	return ""
}

func pastaDe(p string) string {
	if i := strings.LastIndexByte(p, '\\'); i >= 0 {
		return p[:i]
	}
	return ""
}

type arquivoCifrado struct {
	quando   time.Time
	caminho  string
	original string // extensão que o arquivo tinha
}

// medirAlcance procura no diário USN o desenho de uma cifragem em massa.
// Devolve nil se não houver.
func medirAlcance(ms []MudancaArquivo, inicioDiario time.Time) *AlcanceCifragem {
	grupos := map[string]map[string]arquivoCifrado{} // extensão nova -> caminho -> arquivo
	por := func(ext string, a arquivoCifrado) {
		if ext == "" || ext == a.original || len(ext) > 40 || reExtComum.MatchString(ext) {
			return
		}
		g := grupos[ext]
		if g == nil {
			g = map[string]arquivoCifrado{}
			grupos[ext] = g
		}
		k := strings.ToLower(a.caminho)
		if _, tem := g[k]; !tem {
			g[k] = a
		}
	}
	apagados := map[string]time.Time{}
	for _, m := range ms {
		if m.Tipo == "apagado" && !m.Diretorio {
			apagados[strings.ToLower(m.Caminho)] = m.Horario
		}
	}
	for _, m := range ms {
		if m.Diretorio || m.Horario.IsZero() || reRuidoUSN.MatchString(strings.ToLower(m.Caminho)) {
			continue
		}
		ext := extMinuscula(baseNome(m.Caminho))
		switch m.Tipo {
		case "renomeado":
			if !strings.EqualFold(pastaDe(m.NomeAntigo), pastaDe(m.Caminho)) {
				continue // movido de pasta: não é o desenho
			}
			por(ext, arquivoCifrado{m.Horario, m.Caminho, extMinuscula(baseNome(m.NomeAntigo))})
		case "criado":
			// relatorio.docx.cifrado criado e relatorio.docx apagado logo depois
			if ext == "" {
				continue
			}
			original := m.Caminho[:len(m.Caminho)-len(ext)]
			if t, ok := apagados[strings.ToLower(original)]; ok && !t.Before(m.Horario) && t.Sub(m.Horario) <= esperaExclusao {
				por(ext, arquivoCifrado{m.Horario, m.Caminho, extMinuscula(baseNome(original))})
			}
		}
	}

	var melhor *AlcanceCifragem
	for ext, g := range grupos {
		if len(g) < minArquivosCifrados {
			continue
		}
		as := make([]arquivoCifrado, 0, len(g))
		for _, a := range g {
			as = append(as, a)
		}
		sort.Slice(as, func(i, j int) bool {
			if !as[i].quando.Equal(as[j].quando) {
				return as[i].quando.Before(as[j].quando)
			}
			return as[i].caminho < as[j].caminho
		})
		rajada := false
		for i := 0; i+minArquivosCifrados-1 < len(as); i++ {
			if as[i+minArquivosCifrados-1].quando.Sub(as[i].quando) <= janelaCifragem {
				rajada = true
				break
			}
		}
		pastas, tipos, usuarios := map[string]int{}, map[string]int{}, map[string]bool{}
		dados := 0
		for _, a := range as {
			pastas[pastaDe(a.caminho)]++
			t := a.original
			if t == "" {
				t = "(sem extensão)"
			}
			tipos[t]++
			if reDadosDeUsuario.MatchString(a.original) {
				dados++
			}
			if u := rePerfilUsuario.FindStringSubmatch(a.caminho); u != nil {
				usuarios[u[1]] = true
			}
		}
		if !rajada || len(pastas) < minPastasCifradas || len(tipos) < minTiposOriginais || dados < minDadosDeUsuario {
			continue
		}
		if melhor != nil && (melhor.Arquivos > len(as) || (melhor.Arquivos == len(as) && melhor.Extensao < ext)) {
			continue
		}
		x := &AlcanceCifragem{Extensao: ext, Arquivos: len(as), Pastas: len(pastas), Inicio: as[0].quando, Fim: as[len(as)-1].quando,
			Tipos: maiores(tipos, 8), PastasAtingidas: maiores(pastas, 10)}
		for u := range usuarios {
			x.Usuarios = append(x.Usuarios, u)
		}
		sort.Strings(x.Usuarios)
		for i := 0; i < len(as) && i < 3; i++ {
			x.Exemplos = append(x.Exemplos, as[i].caminho)
		}
		melhor = x
	}

	// Nota de resgate: o mesmo nome de arquivo de texto criado em muitas pastas.
	type nota struct {
		pastas   map[string]bool
		primeiro time.Time
		ultimo   time.Time
		caminho  string
		nome     string
	}
	notas := map[string]*nota{}
	for _, m := range ms {
		if m.Tipo != "criado" || m.Diretorio || m.Horario.IsZero() {
			continue
		}
		nome := baseNome(m.Caminho)
		if !reNota.MatchString(nome) || reRuidoUSN.MatchString(strings.ToLower(m.Caminho)) {
			continue
		}
		if melhor != nil && (m.Horario.Before(melhor.Inicio.Add(-margemNota)) || m.Horario.After(melhor.Fim.Add(margemNota))) {
			continue
		}
		k := strings.ToLower(nome)
		n := notas[k]
		if n == nil {
			n = &nota{pastas: map[string]bool{}, primeiro: m.Horario, caminho: m.Caminho, nome: nome}
			notas[k] = n
		}
		n.pastas[strings.ToLower(pastaDe(m.Caminho))] = true
		if m.Horario.Before(n.primeiro) {
			n.primeiro, n.caminho = m.Horario, m.Caminho
		}
		if m.Horario.After(n.ultimo) {
			n.ultimo = m.Horario
		}
	}
	var escolhida *nota
	for _, n := range notas {
		minimo := minPastasNota
		if melhor == nil {
			minimo = minPastasNotaSozinha
			if n.ultimo.Sub(n.primeiro) > janelaCifragem {
				continue
			}
		}
		if len(n.pastas) < minimo {
			continue
		}
		if escolhida == nil || len(n.pastas) > len(escolhida.pastas) || (len(n.pastas) == len(escolhida.pastas) && n.nome < escolhida.nome) {
			escolhida = n
		}
	}
	if melhor == nil && escolhida == nil {
		return nil
	}
	if melhor == nil {
		melhor = &AlcanceCifragem{Inicio: escolhida.primeiro, Fim: escolhida.ultimo}
	}
	if escolhida != nil {
		melhor.Nota, melhor.CaminhoNota, melhor.PastasComNota = escolhida.nome, escolhida.caminho, len(escolhida.pastas)
	}
	melhor.InicioNoDiario = !inicioDiario.IsZero() && melhor.Inicio.Sub(inicioDiario) > time.Hour
	return melhor
}

// maiores devolve as n chaves com mais arquivos, da maior para a menor.
func maiores(m map[string]int, n int) []ContagemAlcance {
	cs := make([]ContagemAlcance, 0, len(m))
	for k, v := range m {
		cs = append(cs, ContagemAlcance{k, v})
	}
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].Arquivos != cs[j].Arquivos {
			return cs[i].Arquivos > cs[j].Arquivos
		}
		return cs[i].Nome < cs[j].Nome
	})
	if len(cs) > n {
		cs = cs[:n]
	}
	return cs
}

// Duracao descreve o tempo entre o primeiro e o último arquivo.
func (x *AlcanceCifragem) Duracao() string {
	d := x.Fim.Sub(x.Inicio)
	if d < time.Minute {
		return "menos de 1 minuto"
	}
	return duracaoPorExtenso(d)
}

// regraAlcance transforma o alcance medido em achado.
func regraAlcance(x *AlcanceCifragem, arqUSN string) []Achado {
	if x == nil {
		return nil
	}
	const f = "2006-01-02 15:04:05Z"
	if x.Arquivos == 0 {
		a := novo("win.ransomware.nota_em_varias_pastas", Alta, "impacto", "T1486",
			fmt.Sprintf("O mesmo arquivo de texto foi criado em %d pastas: %s", x.PastasComNota, x.Nota),
			"O diário do NTFS mostra o mesmo arquivo sendo criado em muitas pastas num intervalo curto. É o que um ransomware faz com a nota de resgate. A análise não mediu troca de extensão em massa: os arquivos podem ter sido cifrados sem mudar de nome, ou a criação tem outra origem (um programa que deixa um arquivo de instruções em cada pasta).",
			"Abra uma das cópias numa máquina isolada e leia o conteúdo. Se for nota de resgate, trate como incidente de ransomware: isole a máquina, não pague nem responda sem a direção e o jurídico, e levante os backups.").
			com(arqUSN, fmt.Sprintf("%s criado em %d pastas entre %s e %s; primeira cópia: %s", x.Nota, x.PastasComNota, x.Inicio.Format(f), x.Fim.Format(f), x.CaminhoNota)).
			arq(x.CaminhoNota)
		return []Achado{a.em(x.Inicio).chave("nota|" + strings.ToLower(x.Nota))}
	}
	var pastas []string
	for _, p := range x.PastasAtingidas {
		pastas = append(pastas, fmt.Sprintf("%s (%d)", p.Nome, p.Arquivos))
	}
	a := novo("win.ransomware.cifragem_em_massa", Critica, "impacto", "T1486",
		fmt.Sprintf("Indício de cifragem em massa: %d arquivos passaram a ter a extensão %s", x.Arquivos, x.Extensao),
		fmt.Sprintf("Em %s, %d arquivos de tipos diferentes, em %d pastas, ganharam a mesma extensão nova (%s). É o desenho que um ransomware deixa no diário do NTFS ao cifrar os arquivos. O número vem só do que o diário ainda guarda: o alcance real pode ser maior.", x.Duracao(), x.Arquivos, x.Pastas, x.Extensao),
		"Isole a máquina da rede sem desligá-la. Use o início medido para procurar, na linha do tempo, o programa que rodou pouco antes e por onde ele entrou. Confira nas outras máquinas e nos compartilhamentos se a mesma extensão aparece. Levante os backups anteriores ao início e teste a restauração antes de apagar qualquer coisa.").
		com(arqUSN, fmt.Sprintf("%d arquivos em %d pastas com a extensão %s, de %s a %s", x.Arquivos, x.Pastas, x.Extensao, x.Inicio.Format(f), x.Fim.Format(f))).
		com(arqUSN, "pastas mais atingidas: "+strings.Join(pastas, "; ")).
		com(arqUSN, "primeiros arquivos: "+strings.Join(x.Exemplos, "; "))
	if x.Nota != "" {
		a = a.com(arqUSN, fmt.Sprintf("possível nota de resgate: %s, criada em %d pastas (uma cópia: %s)", x.Nota, x.PastasComNota, x.CaminhoNota)).arq(x.CaminhoNota)
	}
	return []Achado{a.em(x.Inicio).chave("cifragem|" + x.Extensao)}
}

// SombrasApagadas informa se algum achado aponta o apagamento das cópias de
// sombra ou do ambiente de recuperação (T1490).
func (r *Resultado) SombrasApagadas() bool {
	for _, a := range r.Achados {
		if a.Tecnica == "T1490" {
			return true
		}
	}
	return false
}
