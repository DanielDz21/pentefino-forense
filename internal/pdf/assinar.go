package pdf

// Assinatura digital dentro do PDF (PAdES, ETSI EN 319 142): o documento
// ganha uma atualização incremental com um campo de assinatura invisível, e a
// assinatura CMS cobre o arquivo inteiro, menos o espaço reservado para ela.
//
// Vale para os PDF que este pacote gera (tabela de referências clássica,
// catálogo e páginas como objetos soltos). Não é um assinador de PDF genérico.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"
)

// espacoAssinatura é o tamanho reservado para a assinatura CMS, em bytes:
// cabe a cadeia de certificados e um carimbo do tempo embutido.
const espacoAssinatura = 24000

// OpcoesAssinatura são os dados que vão no dicionário da assinatura.
type OpcoesAssinatura struct {
	Nome   string    // quem assina
	Motivo string    // por que assina
	Quando time.Time // zero = agora
}

var (
	reInicioXref = regexp.MustCompile(`startxref\s+(\d+)\s+%%EOF\s*$`)
	reRaiz       = regexp.MustCompile(`/Root (\d+) 0 R`)
	reInfo       = regexp.MustCompile(`/Info (\d+) 0 R`)
	reTamanho    = regexp.MustCompile(`/Size (\d+)`)
	rePrimeira   = regexp.MustCompile(`/Kids \[(\d+) 0 R`)
	rePaginas    = regexp.MustCompile(`/Pages (\d+) 0 R`)
	reFaixa      = regexp.MustCompile(`/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]`)
)

// corpoDoObjeto devolve o dicionário de um objeto solto ("N 0 obj << ... >> endobj").
func corpoDoObjeto(doc []byte, num int) (string, error) {
	m := regexp.MustCompile(`(?:^|\n)`+strconv.Itoa(num)+` 0 obj\n`).FindAllIndex(doc, -1)
	if len(m) == 0 {
		return "", fmt.Errorf("objeto %d não encontrado", num)
	}
	ini := m[len(m)-1][1] // a última definição é a que vale
	fim := bytes.Index(doc[ini:], []byte("\nendobj"))
	if fim < 0 {
		return "", fmt.Errorf("objeto %d sem fim", num)
	}
	corpo := bytes.TrimSpace(doc[ini : ini+fim])
	if !bytes.HasPrefix(corpo, []byte("<<")) || !bytes.HasSuffix(corpo, []byte(">>")) || bytes.Contains(corpo, []byte("stream")) {
		return "", fmt.Errorf("objeto %d não é um dicionário simples", num)
	}
	return string(corpo), nil
}

// Assinar devolve o PDF com uma assinatura. "assinar" recebe o SHA-256 do que
// é coberto e devolve a assinatura CMS destacada em DER.
func Assinar(doc []byte, op OpcoesAssinatura, assinar func(resumo []byte) ([]byte, error)) ([]byte, error) {
	if !bytes.HasPrefix(doc, []byte("%PDF-")) {
		return nil, errors.New("o arquivo não é um PDF")
	}
	if reFaixa.Match(doc) {
		return nil, errors.New("o PDF já tem assinatura; assinar de novo não é suportado")
	}
	mx := reInicioXref.FindSubmatch(doc)
	if mx == nil {
		return nil, errors.New("PDF sem tabela de referências no fim")
	}
	xrefAntigo, _ := strconv.Atoi(string(mx[1]))
	if xrefAntigo <= 0 || xrefAntigo >= len(doc) || !bytes.HasPrefix(doc[xrefAntigo:], []byte("xref")) {
		return nil, errors.New("PDF com tabela de referências em formato não suportado")
	}
	rodape := doc[xrefAntigo:]
	numero := func(re *regexp.Regexp, onde []byte) (int, bool) {
		m := re.FindSubmatch(onde)
		if m == nil {
			return 0, false
		}
		n, err := strconv.Atoi(string(m[1]))
		return n, err == nil && n > 0 && n < 1<<24
	}
	raiz, ok1 := numero(reRaiz, rodape)
	tamanho, ok2 := numero(reTamanho, rodape)
	if !ok1 || !ok2 {
		return nil, errors.New("rodapé do PDF sem /Root ou /Size")
	}
	catalogo, err := corpoDoObjeto(doc, raiz)
	if err != nil {
		return nil, err
	}
	nPaginas, ok := numero(rePaginas, []byte(catalogo))
	if !ok {
		return nil, errors.New("catálogo sem /Pages")
	}
	arvore, err := corpoDoObjeto(doc, nPaginas)
	if err != nil {
		return nil, err
	}
	nPagina, ok := numero(rePrimeira, []byte(arvore))
	if !ok {
		return nil, errors.New("PDF sem páginas")
	}
	pagina, err := corpoDoObjeto(doc, nPagina)
	if err != nil {
		return nil, err
	}
	if bytes.Contains([]byte(pagina), []byte("/Annots")) || bytes.Contains([]byte(catalogo), []byte("/AcroForm")) {
		return nil, errors.New("PDF com formulário ou anotações: não suportado")
	}
	quando := op.Quando
	if quando.IsZero() {
		quando = time.Now()
	}
	nAssin, nCampo := tamanho, tamanho+1

	out := bytes.NewBuffer(append([]byte{}, doc...))
	if !bytes.HasSuffix(doc, []byte("\n")) {
		out.WriteByte('\n')
	}
	posicoes := map[int]int{}
	obj := func(num int, corpo string) {
		posicoes[num] = out.Len()
		fmt.Fprintf(out, "%d 0 obj\n%s\nendobj\n", num, corpo)
	}
	// O dicionário da assinatura: /ByteRange com largura fixa, preenchido depois.
	posicoes[nAssin] = out.Len()
	fmt.Fprintf(out, "%d 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /ByteRange [", nAssin)
	posFaixa := out.Len()
	out.WriteString("0 0000000000 0000000000 0000000000] /Contents ")
	posConteudo := out.Len()
	out.WriteByte('<')
	out.Write(bytes.Repeat([]byte{'0'}, 2*espacoAssinatura))
	out.WriteByte('>')
	fimConteudo := out.Len()
	fmt.Fprintf(out, " /M (%s)", "D:"+quando.UTC().Format("20060102150405")+"Z")
	if op.Nome != "" {
		fmt.Fprintf(out, " /Name %s", textoInfo(op.Nome))
	}
	if op.Motivo != "" {
		fmt.Fprintf(out, " /Reason %s", textoInfo(op.Motivo))
	}
	out.WriteString(" >>\nendobj\n")
	obj(nCampo, fmt.Sprintf("<< /Type /Annot /Subtype /Widget /FT /Sig /T (Assinatura1) /V %d 0 R /F 132 /Rect [0 0 0 0] /P %d 0 R >>", nAssin, nPagina))
	obj(nPagina, pagina[:len(pagina)-2]+fmt.Sprintf("/Annots [%d 0 R] >>", nCampo))
	obj(raiz, catalogo[:len(catalogo)-2]+fmt.Sprintf("/AcroForm << /Fields [%d 0 R] /SigFlags 3 >> >>", nCampo))

	xref := out.Len()
	out.WriteString("xref\n")
	for _, n := range []int{raiz, nPagina} {
		fmt.Fprintf(out, "%d 1\n%010d 00000 n \n", n, posicoes[n])
	}
	fmt.Fprintf(out, "%d 2\n%010d 00000 n \n%010d 00000 n \n", nAssin, posicoes[nAssin], posicoes[nCampo])
	fmt.Fprintf(out, "trailer\n<< /Size %d /Root %d 0 R", tamanho+2, raiz)
	if info, ok := numero(reInfo, rodape); ok {
		fmt.Fprintf(out, " /Info %d 0 R", info)
	}
	fmt.Fprintf(out, " /Prev %d >>\nstartxref\n%d\n%%%%EOF\n", xrefAntigo, xref)

	final := out.Bytes()
	faixa := fmt.Sprintf("0 %010d %010d %010d]", posConteudo, fimConteudo, len(final)-fimConteudo)
	copy(final[posFaixa:], faixa)
	h := sha256.New()
	h.Write(final[:posConteudo])
	h.Write(final[fimConteudo:])
	cms, err := assinar(h.Sum(nil))
	if err != nil {
		return nil, err
	}
	if len(cms) > espacoAssinatura {
		return nil, fmt.Errorf("a assinatura (%d bytes) não cabe no espaço reservado no PDF (%d)", len(cms), espacoAssinatura)
	}
	hex.Encode(final[posConteudo+1:], cms)
	return final, nil
}

// AssinaturaLida é o que LerAssinatura tira de um PDF assinado.
type AssinaturaLida struct {
	CMS       []byte // a assinatura, em DER
	Resumo    []byte // SHA-256 do trecho coberto
	CobreTudo bool   // nada foi acrescentado ao arquivo depois da assinatura
}

// LerAssinatura localiza a última assinatura de um PDF. Devolve nil, nil se o
// PDF não tem assinatura.
func LerAssinatura(doc []byte) (*AssinaturaLida, error) {
	ms := reFaixa.FindAllSubmatch(doc, -1)
	if len(ms) == 0 {
		return nil, nil
	}
	m := ms[len(ms)-1]
	var v [4]int
	for i := range v {
		n, err := strconv.Atoi(string(m[i+1]))
		if err != nil || n < 0 || n > len(doc) {
			return nil, errors.New("PDF com /ByteRange inválido")
		}
		v[i] = n
	}
	ini, tam1, pos2, tam2 := v[0], v[1], v[2], v[3]
	if ini != 0 || tam1 <= 0 || pos2 <= tam1 || tam2 > len(doc)-pos2 || doc[tam1] != '<' || doc[pos2-1] != '>' {
		return nil, errors.New("PDF com /ByteRange inválido")
	}
	bruto := make([]byte, hex.DecodedLen(pos2-tam1-2))
	if _, err := hex.Decode(bruto, doc[tam1+1:pos2-1]); err != nil {
		return nil, errors.New("PDF com assinatura ilegível")
	}
	// O espaço reservado sobra: o tamanho de verdade está no cabeçalho DER.
	if n := tamanhoDER(bruto); n > 0 && n <= len(bruto) {
		bruto = bruto[:n]
	} else {
		return nil, errors.New("PDF com assinatura ilegível")
	}
	h := sha256.New()
	h.Write(doc[:tam1])
	h.Write(doc[pos2 : pos2+tam2])
	return &AssinaturaLida{CMS: bruto, Resumo: h.Sum(nil), CobreTudo: pos2+tam2 == len(doc)}, nil
}

// tamanhoDER devolve o tamanho total do primeiro elemento DER, ou 0.
func tamanhoDER(b []byte) int {
	if len(b) < 2 || b[0] != 0x30 {
		return 0
	}
	if b[1] < 0x80 {
		return 2 + int(b[1])
	}
	n := int(b[1] & 0x7f)
	if n == 0 || n > 4 || len(b) < 2+n {
		return 0
	}
	t := 0
	for _, x := range b[2 : 2+n] {
		t = t<<8 | int(x)
	}
	return 2 + n + t
}
