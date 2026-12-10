// Package definicoes embute no binário as definições de artefatos de triagem.
//
// Cada sistema tem uma pasta (linux/, windows/) com um arquivo YAML por fase da
// ordem de volatilidade. Veja docs/DEFINICOES.md para o formato.
package definicoes

import "embed"

// FS contém os arquivos de definição embutidos.
//
//go:embed perfis.yaml linux/*.yaml windows/*.yaml
var FS embed.FS
