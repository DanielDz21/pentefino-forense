package evidence

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// WriteCustody grava o registro de cadeia de custódia em texto legível,
// com os campos mínimos recomendados pela ISO/IEC 27037 (identificação,
// responsável, data/hora, método de aquisição e valores de integridade).
func WriteCustody(dir string, m *Manifest, manifestSHA string) error {
	var b strings.Builder
	line := func(k, v string) { fmt.Fprintf(&b, "%-32s %s\n", k+":", v) }

	b.WriteString("REGISTRO DE CADEIA DE CUSTÓDIA: COLETA DE TRIAGEM\n")
	b.WriteString(strings.Repeat("=", 72) + "\n\n")
	b.WriteString("1. IDENTIFICAÇÃO\n")
	line("Caso / incidente", m.CaseID)
	line("Responsável pela coleta", m.Examiner)
	if m.Notes != "" {
		line("Observações", m.Notes)
	}
	b.WriteString("\n2. EQUIPAMENTO DE ORIGEM\n")
	line("Hostname", m.Hostname)
	line("Sistema operacional", m.OS+" / "+m.Arch)
	line("Usuário de execução", m.RunAsUser)
	line("Privilégio administrativo", simNao(m.Privileged))
	if m.DiscoMontado != "" {
		line("Origem", "disco montado em "+m.DiscoMontado+", lido na máquina "+m.MaquinaDaColeta+" (não é coleta de máquina ligada)")
	}
	if m.DisparadoPor != "" {
		line("Disparo remoto", m.DisparadoPor)
	}
	line("Fuso horário do equipamento", m.LocalTZ)

	b.WriteString("\n3. AQUISIÇÃO\n")
	line("Ferramenta", m.Tool+" "+m.Version)
	line("SHA-256 da ferramenta", m.ToolSHA256)
	line("Perfil de coleta", m.Profile)
	if m.ProfileDescription != "" {
		line("Finalidade do perfil", m.ProfileDescription)
	}
	externas := 0
	for _, d := range m.Definicoes {
		if d.Externa {
			externas++
			line("Definições externas", d.Arquivo)
			line("  SHA-256", d.SHA256)
		}
	}
	if externas == 0 {
		line("Definições de artefatos", "embutidas na ferramenta")
	}
	line("Início (UTC)", m.Started.UTC().Format(time.RFC3339))
	line("Fim (UTC)", m.Finished.UTC().Format(time.RFC3339))
	line("Duração", m.Finished.Sub(m.Started).Round(time.Second).String())
	c := m.Counts()
	line("Artefatos", fmt.Sprintf("%d ok, %d parciais, %d falhas, %d indisponíveis, %d ignorados",
		c[StatusOK], c[StatusParcial], c[StatusFalha], c[StatusIndisponivel], c[StatusIgnorado]))

	b.WriteString("\n4. INTEGRIDADE\n")
	line("SHA-256 de "+ManifestFile, manifestSHA)
	b.WriteString("Os hashes individuais de cada arquivo estão em " + SumsFile + " e em " + ManifestFile + ".\n")
	b.WriteString("O hash do pacote .zip é gravado ao lado dele, em <pacote>.zip.sha256.\n")
	b.WriteString("Verificação: pentefino verificar <pasta ou .zip>   (ou: sha256sum -c " + SumsFile + ")\n")

	b.WriteString("\n5. TRANSFERÊNCIAS DE CUSTÓDIA (preencher à mão)\n")
	b.WriteString("Data/hora | Entregue por | Recebido por | Finalidade | Assinaturas\n")
	for i := 0; i < 4; i++ {
		b.WriteString(strings.Repeat("_", 72) + "\n")
	}
	return os.WriteFile(filepath.Join(dir, CustodyFile), []byte(b.String()), 0o640)
}

func simNao(v bool) string {
	if v {
		return "sim"
	}
	return "não"
}
