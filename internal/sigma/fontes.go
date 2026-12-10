package sigma

import "fmt"

const (
	canalSysmon    = "microsoft-windows-sysmon/operational"
	canalSecurity  = "security"
	canalPSOper    = "microsoft-windows-powershell/operational"
	canalPSClassic = "windows powershell"
)

// categorias mapeia as categorias genéricas do Sigma para canal e EventIDs.
// process_creation aceita tanto o Sysmon (1) quanto o 4688 do Security,
// cujos campos são traduzidos em Registro (veja DeEvento).
var categorias = map[string][]struct {
	canal string
	ids   []int
}{
	"process_creation":          {{canalSysmon, []int{1}}, {canalSecurity, []int{4688}}},
	"file_change":               {{canalSysmon, []int{2}}},
	"network_connection":        {{canalSysmon, []int{3}}},
	"sysmon_status":             {{canalSysmon, []int{4, 16}}},
	"process_termination":       {{canalSysmon, []int{5}}},
	"driver_load":               {{canalSysmon, []int{6}}},
	"image_load":                {{canalSysmon, []int{7}}},
	"create_remote_thread":      {{canalSysmon, []int{8}}},
	"raw_access_thread":         {{canalSysmon, []int{9}}},
	"process_access":            {{canalSysmon, []int{10}}},
	"file_event":                {{canalSysmon, []int{11}}},
	"registry_add":              {{canalSysmon, []int{12}}},
	"registry_delete":           {{canalSysmon, []int{12}}},
	"registry_set":              {{canalSysmon, []int{13}}},
	"registry_rename":           {{canalSysmon, []int{14}}},
	"registry_event":            {{canalSysmon, []int{12, 13, 14}}},
	"create_stream_hash":        {{canalSysmon, []int{15}}},
	"pipe_created":              {{canalSysmon, []int{17, 18}}},
	"wmi_event":                 {{canalSysmon, []int{19, 20, 21}}},
	"dns_query":                 {{canalSysmon, []int{22}}},
	"file_delete":               {{canalSysmon, []int{23, 26}}},
	"clipboard_capture":         {{canalSysmon, []int{24}}},
	"process_tampering":         {{canalSysmon, []int{25}}},
	"file_block":                {{canalSysmon, []int{27, 28}}},
	"file_executable_detected":  {{canalSysmon, []int{29}}},
	"sysmon_error":              {{canalSysmon, []int{255}}},
	"ps_module":                 {{canalPSOper, []int{4103}}},
	"ps_script":                 {{canalPSOper, []int{4104}}},
	"ps_classic_start":          {{canalPSClassic, []int{400}}},
	"ps_classic_provider_start": {{canalPSClassic, []int{600}}},
	"ps_classic_script":         {{canalPSClassic, []int{800}}},
}

// servicos mapeia logsource.service para o nome do canal do Windows.
var servicos = map[string]string{
	"security":                             canalSecurity,
	"system":                               "system",
	"application":                          "application",
	"sysmon":                               canalSysmon,
	"powershell":                           canalPSOper,
	"powershell-classic":                   canalPSClassic,
	"windefend":                            "microsoft-windows-windows defender/operational",
	"taskscheduler":                        "microsoft-windows-taskscheduler/operational",
	"wmi":                                  "microsoft-windows-wmi-activity/operational",
	"terminalservices-localsessionmanager": "microsoft-windows-terminalservices-localsessionmanager/operational",
	"bits-client":                          "microsoft-windows-bits-client/operational",
	"codeintegrity-operational":            "microsoft-windows-codeintegrity/operational",
	"firewall-as":                          "microsoft-windows-windows firewall with advanced security/firewall",
	"applocker":                            "", // vários canais: tratado em canaisAppLocker
	"dns-client":                           "microsoft-windows-dns-client/operational",
	"ntlm":                                 "microsoft-windows-ntlm/operational",
	"security-mitigations":                 "", // kernel e user mode
	"openssh":                              "openssh/operational",
	"smbclient-security":                   "microsoft-windows-smbclient/security",
	"lsa-server":                           "microsoft-windows-lsa/operational",
	"capi2":                                "microsoft-windows-capi2/operational",
	"driver-framework":                     "microsoft-windows-driverframeworks-usermode/operational",
	"shell-core":                           "microsoft-windows-shell-core/operational",
	"appxdeployment-server":                "microsoft-windows-appxdeploymentserver/operational",
	"appxpackaging-om":                     "microsoft-windows-appxpackagingom/microsoft-windows-appxpackaging/operational",
	"appmodel-runtime":                     "microsoft-windows-appmodel-runtime/admin",
	"dns-server":                           "dns server",
	"msexchange-management":                "msexchange management",
	"ldap":                                 "microsoft-windows-ldap-client/debug",
	"diagnosis-scripted":                   "microsoft-windows-diagnosis-scripted/operational",
	"smbserver-connectivity":               "microsoft-windows-smbserver/connectivity",
	"certificateservicesclient-lifecycle-system": "microsoft-windows-certificateservicesclient-lifecycle-system/operational",
	"iis-configuration":                          "microsoft-iis-configuration/operational",
	"microsoft-servicebus-client":                "microsoft-servicebus-client",
	"terminalservices-remoteconnectionmanager":   "microsoft-windows-terminalservices-remoteconnectionmanager/operational",
}

var canaisMultiplos = map[string][]string{
	"applocker": {
		"microsoft-windows-applocker/exe and dll", "microsoft-windows-applocker/msi and script",
		"microsoft-windows-applocker/packaged app-deployment", "microsoft-windows-applocker/packaged app-execution",
	},
	"security-mitigations": {
		"microsoft-windows-security-mitigations/kernel mode", "microsoft-windows-security-mitigations/user mode",
	},
}

// mapearFonte devolve, por canal, os EventIDs em que a regra deve ser
// avaliada (nil = qualquer EventID). Mapa vazio = qualquer canal.
func mapearFonte(categoria, servico string) (map[string][]int, error) {
	out := map[string][]int{}
	switch {
	case categoria != "":
		m, ok := categorias[categoria]
		if !ok {
			return nil, fmt.Errorf("categoria %q: %w", categoria, ErrNaoSuportada)
		}
		if len(m) > 1 && servico != "" {
			return nil, fmt.Errorf("categoria com serviço: %w", ErrNaoSuportada)
		}
		for _, x := range m {
			out[x.canal] = x.ids
		}
	case servico != "":
		if c, ok := canaisMultiplos[servico]; ok {
			for _, k := range c {
				out[k] = nil
			}
			break
		}
		c, ok := servicos[servico]
		if !ok || c == "" {
			return nil, fmt.Errorf("serviço %q: %w", servico, ErrNaoSuportada)
		}
		out[c] = nil
	}
	return out, nil
}
