package main

import (
	"fmt"
	"strings"
)

// manifestos devolve os arquivos que os gerenciadores de pacote do Windows e o
// Homebrew leem. Eles não levam o binário: apontam para o arquivo da release
// no GitHub e trazem o SHA-256 dele. Chave: nome do arquivo na pasta de saída (sem subpastas, porque a release
// anexa os arquivos soltos). Ao publicar, o do Scoop vira pentefino.json num
// bucket e o do Homebrew, pentefino-forense.rb num tap.
func manifestos(versao, num, pre string, hashes map[string]string) map[string]string {
	v := num
	if pre != "" {
		v = num + "-" + pre
	}
	url := func(arq string) string { return endereco + "/releases/download/" + versao + "/" + arq }
	const id = "DanielDz21.PentefinoForense"
	maius := strings.ToUpper
	out := map[string]string{}

	// winget: três arquivos, esquema 1.6.0
	base := id
	out[base+".yaml"] = fmt.Sprintf("PackageIdentifier: %s\nPackageVersion: %s\nDefaultLocale: pt-BR\nManifestType: version\nManifestVersion: 1.6.0\n", id, v)
	out[base+".locale.pt-BR.yaml"] = fmt.Sprintf("PackageIdentifier: %s\nPackageVersion: %s\nPackageLocale: pt-BR\nPublisher: Projeto Pente-fino Forense\nPublisherUrl: %s\nPackageName: Pente-fino Forense\nPackageUrl: %s\nLicense: %s\nLicenseUrl: %s/blob/%s/LICENSE\nShortDescription: %s\nDescription: %s\nMoniker: pentefino\nTags:\n- forense\n- dfir\n- resposta-a-incidentes\n- triagem\nManifestType: defaultLocale\nManifestVersion: 1.6.0\n",
		id, v, endereco, endereco, licenca, endereco, versao, resumo, descricao)
	out[base+".installer.yaml"] = fmt.Sprintf("PackageIdentifier: %s\nPackageVersion: %s\nInstallerType: portable\nCommands:\n- pentefino\nInstallers:\n- Architecture: x64\n  InstallerUrl: %s\n  InstallerSha256: %s\n- Architecture: arm64\n  InstallerUrl: %s\n  InstallerSha256: %s\nManifestType: installer\nManifestVersion: 1.6.0\n",
		id, v, url("pentefino_windows_amd64.exe"), maius(hashes["pentefino_windows_amd64.exe"]), url("pentefino_windows_arm64.exe"), maius(hashes["pentefino_windows_arm64.exe"]))

	// Scoop: o "#/pentefino.exe" renomeia o arquivo baixado
	out["scoop_pentefino.json"] = fmt.Sprintf(`{
    "version": %q,
    "description": %q,
    "homepage": %q,
    "license": %q,
    "architecture": {
        "64bit": {
            "url": %q,
            "hash": %q
        },
        "arm64": {
            "url": %q,
            "hash": %q
        }
    },
    "bin": "pentefino.exe",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "%s/releases/download/v$version/pentefino_windows_amd64.exe#/pentefino.exe"
            },
            "arm64": {
                "url": "%s/releases/download/v$version/pentefino_windows_arm64.exe#/pentefino.exe"
            }
        }
    }
}
`, v, resumo, endereco, licenca, url("pentefino_windows_amd64.exe")+"#/pentefino.exe", hashes["pentefino_windows_amd64.exe"],
		url("pentefino_windows_arm64.exe")+"#/pentefino.exe", hashes["pentefino_windows_arm64.exe"], endereco, endereco)

	// Homebrew (só Linux: não há binário para macOS)
	out["homebrew_pentefino-forense.rb"] = fmt.Sprintf(`class PentefinoForense < Formula
  desc %q
  homepage %q
  version %q
  license %q
  depends_on :linux

  on_linux do
    on_intel do
      url %q
      sha256 %q
    end
    on_arm do
      url %q
      sha256 %q
    end
  end

  def install
    bin.install Dir["pentefino_linux_*"].first => "pentefino"
  end

  test do
    assert_match "pentefino", shell_output("#{bin}/pentefino versao")
  end
end
`, resumo, endereco, v, licenca, url("pentefino_linux_amd64"), hashes["pentefino_linux_amd64"], url("pentefino_linux_arm64"), hashes["pentefino_linux_arm64"])
	return out
}
