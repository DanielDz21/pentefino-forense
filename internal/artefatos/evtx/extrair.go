package evtx

import (
	"strconv"
	"strings"
	"time"
)

// Filho devolve o primeiro filho com o nome dado (ou nil).
func (e *Elemento) Filho(nome string) *Elemento {
	if e == nil {
		return nil
	}
	for _, f := range e.Filhos {
		if f.Nome == nome {
			return f
		}
	}
	return nil
}

// extrair monta o Evento a partir da árvore <Event>.
func extrair(raiz *Elemento) Evento {
	ev := Evento{Dados: map[string]string{}}
	if raiz == nil {
		return ev
	}
	sys := raiz.Filho("System")
	if sys != nil {
		if p := sys.Filho("Provider"); p != nil {
			ev.Provedor = p.Attrs["Name"]
			if ev.Provedor == "" {
				ev.Provedor = p.Attrs["EventSourceName"]
			}
		}
		if id := sys.Filho("EventID"); id != nil {
			n, _ := strconv.Atoi(strings.TrimSpace(id.Texto))
			// EventID com Qualifiers: o ID real são os 16 bits baixos
			ev.EventID = n & 0xFFFF
		}
		if l := sys.Filho("Level"); l != nil {
			ev.Nivel, _ = strconv.Atoi(strings.TrimSpace(l.Texto))
		}
		if t := sys.Filho("TimeCreated"); t != nil {
			if h, err := time.Parse(time.RFC3339Nano, t.Attrs["SystemTime"]); err == nil {
				ev.Horario = h.UTC()
			}
		}
		if c := sys.Filho("Channel"); c != nil {
			ev.Canal = c.Texto
		}
		if c := sys.Filho("Computer"); c != nil {
			ev.Computador = c.Texto
		}
		if s := sys.Filho("Security"); s != nil {
			ev.UsuarioSID = s.Attrs["UserID"]
		}
		if x := sys.Filho("Execution"); x != nil {
			ev.ProcessoID, _ = strconv.Atoi(x.Attrs["ProcessID"])
		}
	}
	if ed := raiz.Filho("EventData"); ed != nil {
		semNome := 0
		for _, d := range ed.Filhos {
			nome := d.Attrs["Name"]
			if nome == "" {
				nome = d.Nome
				if d.Nome == "Data" {
					if semNome > 0 {
						nome = "Data" + strconv.Itoa(semNome)
					}
					semNome++
				}
			}
			ev.Dados[nome] = textoCompleto(d)
		}
	}
	if ud := raiz.Filho("UserData"); ud != nil {
		for _, f := range ud.Filhos {
			achatar(f, "", ev.Dados)
		}
	}
	return ev
}

// achatar copia as folhas de UserData para o mapa, usando o nome do elemento
// (ou caminho pai.filho quando o nome se repete).
func achatar(e *Elemento, prefixo string, m map[string]string) {
	if len(e.Filhos) == 0 {
		k := e.Nome
		if _, existe := m[k]; existe && prefixo != "" {
			k = prefixo + "." + e.Nome
		}
		m[k] = e.Texto
		return
	}
	for _, f := range e.Filhos {
		achatar(f, e.Nome, m)
	}
}

func textoCompleto(e *Elemento) string {
	if len(e.Filhos) == 0 {
		return e.Texto
	}
	var sb strings.Builder
	sb.WriteString(e.Texto)
	for _, f := range e.Filhos {
		sb.WriteString(textoCompleto(f))
	}
	return sb.String()
}
