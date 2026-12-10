package collector

import (
	"encoding/base64"
	"strings"
	"unicode/utf16"
)

// ps monta uma chamada ao Windows PowerShell 5.1 (presente em todo Windows suportado),
// sem perfil do usuário e com saída em UTF-8. O script vai em -EncodedCommand
// (UTF-16LE em Base64) para evitar problemas de escape de aspas na linha de comando.
func ps(script string) []string {
	full := "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; " + script
	return []string{"powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodePS(full)}
}

func encodePS(s string) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// describeCmd devolve a linha de comando legível para o manifesto,
// decodificando o script PowerShell quando houver.
func describeCmd(cmd []string) string {
	for i, a := range cmd {
		if a == "-EncodedCommand" && i+1 < len(cmd) {
			if raw, err := base64.StdEncoding.DecodeString(cmd[i+1]); err == nil && len(raw)%2 == 0 {
				u := make([]uint16, len(raw)/2)
				for j := range u {
					u[j] = uint16(raw[2*j]) | uint16(raw[2*j+1])<<8
				}
				return strings.Join(cmd[:i], " ") + " -Command " + string(utf16.Decode(u))
			}
		}
	}
	return strings.Join(cmd, " ")
}

// csvOut envolve o script num bloco para que comandos como foreach possam ser
// encadeados no pipeline, e converte o resultado em CSV.
func csvOut(s string) string { return "& {\n" + s + "\n} | ConvertTo-Csv -NoTypeInformation" }
