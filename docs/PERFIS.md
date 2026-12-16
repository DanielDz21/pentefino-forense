# Perfis de coleta

O `pentefino coletar` tem dois tipos de perfil, escolhidos com `-perfil`:

- **Por tempo:** `rapido` (padrão, poucos minutos) e `completo` (tudo).
- **Por cenário:** escolhem os artefatos pelo tipo de incidente e pelas
  perguntas que a equipe precisa responder. Coletam menos que o `completo`,
  mas o que importa para aquele caso, inclusive artefatos que o `rapido` deixa
  de fora.

```sh
pentefino perfis                                  # lista os perfis e as perguntas
pentefino listar -perfil ransomware -so windows   # artefatos de um perfil
pentefino coletar -perfil ransomware -caso INC-2027-001 -responsavel "Ana"
```

O manifesto, a cadeia de custódia e o relatório registram o perfil usado e as
perguntas dele. Os artefatos que ficaram de fora aparecem no manifesto como
`ignorado`, com o motivo "fora do perfil". A captura de RAM (`-memoria`) é
pedida à parte e vale com qualquer perfil.

Cada perfil declara os cenários do [laboratório](../lab/ROTEIRO.md) que a
coleta precisa revelar; o workflow `laboratorio.yml` coleta com cada perfil
depois da simulação e falha se algum cenário prometido não aparecer.

## Perfis da equipe

Um arquivo `.yaml` na pasta passada em `-definicoes` pode trazer perfis
próprios, ou substituir um embutido usando o mesmo `id`:

```yaml
perfis:
  - id: fraude-interna
    descricao: 'Uso indevido de sistema interno por funcionário'
    perguntas:
      - 'Quais sistemas a pessoa acessou pelo navegador, e quando?'
      - 'Que arquivos ela abriu ou copiou?'
    categorias: [navegadores, sessoes]         # categorias inteiras
    incluir: ['arquivos.recentes', 'logs.evtx.*']  # ids, com * e ?
    excluir: ['logs.evtx.application']
```

Um artefato entra se a categoria dele está em `categorias` ou o id casa com
`incluir`, e não casa com `excluir`. `pentefino definicoes -validar <pasta>`
confere o arquivo.

O restante desta página é gerado por `pentefino perfis -markdown`.

## `volateis`

Só o que se perde ao desligar: processos, conexões e sessões. Para os primeiros minutos, antes de isolar ou desligar a máquina.

**Perguntas que responde**

- O que está em execução agora, com qual linha de comando e a partir de qual arquivo?
- Com quais endereços a máquina está conversando e qual processo abriu cada conexão?
- Quem está com sessão aberta, local ou remota?

| Sistema | Artefatos | Cenários do laboratório |
|---|---|---|
| windows | 16 | W7, W10 |
| linux | 13 | L4, L5 |

<details><summary>Artefatos no windows</summary>

`sistema.host`, `processos.cim`, `processos.tasklist`, `processos.servicos`, `rede.conexoes`, `rede.conexoes_binario`, `sessoes.usuarios`, `sessoes.smb_entrada`, `rede.dns_cache`, `rede.arp`, `rede.rotas`, `rede.interfaces`, `rede.unidades_mapeadas`, `rede.compartilhamentos`, `rede.firewall`, `rede.hosts`

</details>

<details><summary>Artefatos no linux</summary>

`sistema.host`, `processos.proc`, `processos.isolamento`, `processos.ps`, `rede.conexoes_proc`, `rede.conexoes`, `sessoes.ativas`, `rede.interfaces`, `rede.rotas`, `rede.vizinhos`, `rede.firewall_nft`, `rede.firewall_iptables`, `rede.config`

</details>

## `ransomware`

Máquina cifrada ou com nota de resgate: reconstrói a entrada, a execução, a persistência e o apagamento de rastros.

**Perguntas que responde**

- Por onde o atacante entrou (RDP, SMB, serviço exposto, conta válida) e quando?
- Qual programa cifrou os arquivos, de onde ele veio e quando rodou pela primeira vez?
- As defesas foram desligadas, as cópias de sombra apagadas ou os logs limpos?
- Há persistência que faria o ataque voltar depois da restauração?
- A máquina se conectou a outras da rede (movimento lateral)?

| Sistema | Artefatos | Cenários do laboratório |
|---|---|---|
| windows | 58 | W1, W2, W3, W4, W5, W6, W7, W8, W9, W11, W12, W16, W17 |
| linux | 63 | L1, L2, L3, L4, L5, L6, L7, L8, L9, L11, L14 |

<details><summary>Artefatos no windows</summary>

`sistema.host`, `processos.cim`, `sistema.modulos_kernel`, `processos.tasklist`, `processos.servicos`, `rede.conexoes`, `rede.conexoes_binario`, `sessoes.usuarios`, `sessoes.smb_entrada`, `rede.dns_cache`, `rede.arp`, `rede.rotas`, `rede.interfaces`, `rede.unidades_mapeadas`, `rede.compartilhamentos`, `rede.firewall`, `rede.hosts`, `sistema.systeminfo`, `sistema.instalacao`, `contas.usuarios_locais`, `contas.administradores`, `contas.whoami`, `sistema.programas`, `sistema.defender`, `persistencia.tarefas`, `persistencia.tarefas_detalhe`, `persistencia.servicos`, `persistencia.run_keys`, `persistencia.wmi`, `persistencia.inicializar`, `logs.eventos_chave`, `logs.evtx.security`, `logs.evtx.system`, `logs.evtx.microsoft-windows-powershell_operational`, `logs.evtx.microsoft-windows-sysmon_operational`, `logs.evtx.microsoft-windows-windows_defender_operational`, `logs.evtx.microsoft-windows-terminalservices-localsessionmanager_operational`, `logs.evtx.application`, `logs.evtx.windows_powershell`, `logs.evtx.microsoft-windows-taskscheduler_operational`, `logs.evtx.microsoft-windows-terminalservices-remoteconnectionmanager_operational`, `logs.evtx.microsoft-windows-wmi-activity_operational`, `logs.evtx.microsoft-windows-bits-client_operational`, `logs.evtx.microsoft-windows-codeintegrity_operational`, `logs.evtx.microsoft-windows-windows_firewall_with_advanced_security_firewall`, `logs.evtx.microsoft-windows-applocker_exe_and_dll`, `logs.historico_powershell`, `execucao.prefetch`, `ntfs.mft`, `ntfs.usnjrnl`, `registro.usuarios_amcache`, `arquivos.bloqueados`, `arquivos.recentes`, `registro.system`, `registro.software`, `registro.sam`, `registro.security`, `arquivos.temporarios`

</details>

<details><summary>Artefatos no linux</summary>

`sistema.host`, `processos.proc`, `processos.isolamento`, `processos.ps`, `rede.conexoes_proc`, `rede.conexoes`, `processos.arquivos_abertos`, `sessoes.ativas`, `sistema.modulos`, `rede.interfaces`, `rede.rotas`, `rede.vizinhos`, `rede.firewall_nft`, `rede.firewall_iptables`, `rede.config`, `sistema.uname`, `sistema.release`, `sistema.uptime`, `sistema.montagens`, `sistema.disco`, `contas.arquivos`, `contas.ultimos_logins`, `contas.logins_falhos`, `contas.wtmp`, `contas.btmp`, `contas.lastlog`, `sistema.pacotes`, `docker.conteineres`, `docker.inspecao`, `docker.imagens`, `docker.redes`, `docker.volumes`, `docker.alteracoes`, `conteineres.camadas`, `docker.processos`, `docker.eventos`, `podman.inspecao`, `cri.pods`, `cri.conteineres`, `cri.inspecao`, `cri.inspecao_pods`, `cri.imagens`, `k8s.manifestos_estaticos`, `k8s.kubelet`, `persistencia.cron`, `persistencia.cron_alvos`, `persistencia.systemd_units`, `persistencia.systemd_arquivos`, `persistencia.systemd_timers`, `persistencia.systemd_locais`, `persistencia.preload`, `persistencia.ssh`, `persistencia.shell_rc`, `logs.historico_shell`, `logs.autenticacao`, `logs.sistema`, `logs.journal_recente`, `logs.dmesg`, `logs.k8s_auditoria`, `logs.kubelet`, `arquivos.temporarios`, `arquivos.suid`, `arquivos.bodyfile`

</details>

## `vazamento`

Suspeita de cópia ou envio indevido de dados: o que foi aberto, por quem, e para onde pode ter saído.

**Perguntas que responde**

- Quais arquivos e pastas cada usuário abriu, e em que datas?
- Houve uso de pendrive, disco externo ou pasta de rede?
- O que foi baixado ou enviado pelo navegador (webmail, nuvem, sites de compartilhamento)?
- Rodou alguma ferramenta de compactação, sincronização ou envio de arquivos?
- Para quais endereços externos a máquina se conectou?

| Sistema | Artefatos | Cenários do laboratório |
|---|---|---|
| windows | 32 | W10, W13, W14 |
| linux | 26 | L5, L10 |

<details><summary>Artefatos no windows</summary>

`sistema.host`, `processos.cim`, `processos.tasklist`, `processos.servicos`, `rede.conexoes`, `rede.conexoes_binario`, `sessoes.usuarios`, `sessoes.smb_entrada`, `rede.dns_cache`, `rede.arp`, `rede.rotas`, `rede.interfaces`, `rede.unidades_mapeadas`, `rede.compartilhamentos`, `rede.firewall`, `rede.hosts`, `sistema.instalacao`, `contas.usuarios_locais`, `contas.administradores`, `contas.whoami`, `sistema.programas`, `logs.eventos_chave`, `logs.evtx.security`, `logs.historico_powershell`, `execucao.prefetch`, `ntfs.mft`, `ntfs.usnjrnl`, `registro.usuarios_amcache`, `arquivos.recentes`, `navegadores.historico`, `registro.system`, `arquivos.temporarios`

</details>

<details><summary>Artefatos no linux</summary>

`sistema.host`, `processos.proc`, `processos.isolamento`, `processos.ps`, `rede.conexoes_proc`, `rede.conexoes`, `processos.arquivos_abertos`, `sessoes.ativas`, `rede.interfaces`, `rede.rotas`, `rede.vizinhos`, `rede.firewall_nft`, `rede.firewall_iptables`, `rede.config`, `contas.arquivos`, `contas.ultimos_logins`, `contas.logins_falhos`, `contas.wtmp`, `contas.btmp`, `contas.lastlog`, `sistema.pacotes`, `logs.historico_shell`, `logs.autenticacao`, `arquivos.temporarios`, `arquivos.bodyfile_usuarios`, `navegadores.historico`

</details>

## `conta-comprometida`

Senha vazada, login de origem estranha ou conta criada sem autorização: quem entrou, de onde, e o que deixou para trás.

**Perguntas que responde**

- De quais endereços e em quais horários a conta fez login?
- Houve tentativa de adivinhar senha antes do login que deu certo?
- Alguma conta foi criada, promovida a administradora ou teve a senha trocada?
- O que a conta executou depois de entrar?
- Ficou algum acesso que sobrevive à troca da senha (chave SSH, tarefa, serviço, conta nova)?

| Sistema | Artefatos | Cenários do laboratório |
|---|---|---|
| windows | 31 | W2, W3, W4, W9, W11 |
| linux | 27 | L1, L2, L3, L6, L9, L14 |

<details><summary>Artefatos no windows</summary>

`sistema.host`, `processos.cim`, `processos.tasklist`, `processos.servicos`, `rede.conexoes`, `rede.conexoes_binario`, `sessoes.usuarios`, `sessoes.smb_entrada`, `sistema.instalacao`, `contas.usuarios_locais`, `contas.administradores`, `contas.whoami`, `persistencia.tarefas`, `persistencia.tarefas_detalhe`, `persistencia.servicos`, `persistencia.run_keys`, `persistencia.wmi`, `persistencia.inicializar`, `logs.eventos_chave`, `logs.evtx.security`, `logs.evtx.system`, `logs.evtx.microsoft-windows-powershell_operational`, `logs.evtx.microsoft-windows-terminalservices-localsessionmanager_operational`, `logs.evtx.microsoft-windows-terminalservices-remoteconnectionmanager_operational`, `logs.historico_powershell`, `execucao.prefetch`, `registro.usuarios_amcache`, `arquivos.recentes`, `registro.system`, `registro.sam`, `registro.security`

</details>

<details><summary>Artefatos no linux</summary>

`sistema.host`, `processos.proc`, `processos.isolamento`, `processos.ps`, `rede.conexoes_proc`, `rede.conexoes`, `processos.arquivos_abertos`, `sessoes.ativas`, `contas.arquivos`, `contas.ultimos_logins`, `contas.logins_falhos`, `contas.wtmp`, `contas.btmp`, `contas.lastlog`, `persistencia.cron`, `persistencia.cron_alvos`, `persistencia.systemd_units`, `persistencia.systemd_arquivos`, `persistencia.systemd_timers`, `persistencia.systemd_locais`, `persistencia.preload`, `persistencia.ssh`, `persistencia.shell_rc`, `logs.historico_shell`, `logs.autenticacao`, `logs.sistema`, `logs.journal_recente`

</details>

## `servidor-web`

Site ou aplicação web invadida: webshell, comando lançado pelo servidor web, escalada de privilégio e persistência.

**Perguntas que responde**

- Há arquivo novo ou alterado na pasta do site ou nas pastas temporárias (webshell, ferramenta)?
- O processo do servidor web lançou shell, interpretador ou ferramenta de rede?
- Quais requisições antecederam a invasão, e de quais endereços?
- O atacante escalou privilégio (SUID, sudo, serviço) ou criou persistência?
- Há conexão de saída do servidor para a internet (shell reverso, mineração)?

| Sistema | Artefatos | Cenários do laboratório |
|---|---|---|
| windows | 55 | W1, W4, W7, W15 |
| linux | 67 | L1, L4, L5, L7, L8, L13, L14 |

<details><summary>Artefatos no windows</summary>

`sistema.host`, `processos.cim`, `sistema.modulos_kernel`, `processos.tasklist`, `processos.servicos`, `rede.conexoes`, `rede.conexoes_binario`, `sessoes.usuarios`, `sessoes.smb_entrada`, `rede.dns_cache`, `rede.arp`, `rede.rotas`, `rede.interfaces`, `rede.unidades_mapeadas`, `rede.compartilhamentos`, `rede.firewall`, `rede.hosts`, `sistema.systeminfo`, `sistema.instalacao`, `contas.usuarios_locais`, `contas.administradores`, `contas.whoami`, `sistema.programas`, `sistema.defender`, `persistencia.tarefas`, `persistencia.tarefas_detalhe`, `persistencia.servicos`, `persistencia.run_keys`, `persistencia.wmi`, `persistencia.inicializar`, `logs.eventos_chave`, `logs.evtx.security`, `logs.evtx.system`, `logs.evtx.microsoft-windows-powershell_operational`, `logs.evtx.microsoft-windows-sysmon_operational`, `logs.evtx.microsoft-windows-windows_defender_operational`, `logs.evtx.microsoft-windows-terminalservices-localsessionmanager_operational`, `logs.evtx.application`, `logs.evtx.windows_powershell`, `logs.evtx.microsoft-windows-taskscheduler_operational`, `logs.evtx.microsoft-windows-terminalservices-remoteconnectionmanager_operational`, `logs.evtx.microsoft-windows-wmi-activity_operational`, `logs.evtx.microsoft-windows-bits-client_operational`, `logs.evtx.microsoft-windows-codeintegrity_operational`, `logs.evtx.microsoft-windows-windows_firewall_with_advanced_security_firewall`, `logs.evtx.microsoft-windows-applocker_exe_and_dll`, `logs.historico_powershell`, `logs.iis`, `execucao.prefetch`, `ntfs.mft`, `ntfs.usnjrnl`, `registro.usuarios_amcache`, `registro.system`, `arquivos.web`, `arquivos.temporarios`

</details>

<details><summary>Artefatos no linux</summary>

`sistema.host`, `processos.proc`, `processos.isolamento`, `processos.ps`, `rede.conexoes_proc`, `rede.conexoes`, `processos.arquivos_abertos`, `sessoes.ativas`, `sistema.modulos`, `rede.interfaces`, `rede.rotas`, `rede.vizinhos`, `rede.firewall_nft`, `rede.firewall_iptables`, `rede.config`, `sistema.uname`, `sistema.release`, `sistema.uptime`, `sistema.montagens`, `sistema.disco`, `contas.arquivos`, `contas.ultimos_logins`, `contas.logins_falhos`, `contas.wtmp`, `contas.btmp`, `contas.lastlog`, `sistema.pacotes`, `docker.conteineres`, `docker.inspecao`, `docker.imagens`, `docker.redes`, `docker.volumes`, `docker.alteracoes`, `conteineres.camadas`, `docker.processos`, `docker.eventos`, `podman.inspecao`, `cri.pods`, `cri.conteineres`, `cri.inspecao`, `cri.inspecao_pods`, `cri.imagens`, `k8s.manifestos_estaticos`, `k8s.kubelet`, `persistencia.cron`, `persistencia.cron_alvos`, `persistencia.systemd_units`, `persistencia.systemd_arquivos`, `persistencia.systemd_timers`, `persistencia.systemd_locais`, `persistencia.preload`, `persistencia.ssh`, `persistencia.shell_rc`, `logs.historico_shell`, `logs.autenticacao`, `logs.sistema`, `logs.web`, `logs.journal_recente`, `logs.dmesg`, `logs.k8s_auditoria`, `logs.kubelet`, `arquivos.temporarios`, `arquivos.web`, `arquivos.suid`, `arquivos.modificados_7d`, `arquivos.bodyfile`, `arquivos.bodyfile_usuarios`

</details>

## `conteineres`

Servidor de contêineres ou nó de Kubernetes: contêiner com acesso à máquina, programa que não veio da imagem, processo que saiu do isolamento e o que foi feito pelo servidor da API.

**Perguntas que responde**

- Algum contêiner tem acesso à máquina hospedeira (privilegiado, raiz ou soquete do runtime montados, capacidades do kernel)?
- O que foi criado ou alterado dentro dos contêineres depois da imagem, e há programa novo em pasta temporária ou oculta?
- Algum processo de contêiner está rodando fora do isolamento, no espaço da máquina?
- No Kubernetes: quem criou pod com acesso ao nó, executou comando em pod, concedeu papel de administrador ou leu segredos?
- Há manifesto de pod estático plantado no nó, ou o kubelet aceita pedido sem autenticação?

| Sistema | Artefatos | Cenários do laboratório |
|---|---|---|
| windows | 48 | W7, W10 |
| linux | 62 | L4, L5, L11 |

<details><summary>Artefatos no windows</summary>

`sistema.host`, `processos.cim`, `sistema.modulos_kernel`, `processos.tasklist`, `processos.servicos`, `rede.conexoes`, `rede.conexoes_binario`, `sessoes.usuarios`, `sessoes.smb_entrada`, `rede.dns_cache`, `rede.arp`, `rede.rotas`, `rede.interfaces`, `rede.unidades_mapeadas`, `rede.compartilhamentos`, `rede.firewall`, `rede.hosts`, `sistema.systeminfo`, `sistema.instalacao`, `contas.usuarios_locais`, `contas.administradores`, `contas.whoami`, `sistema.programas`, `sistema.defender`, `persistencia.tarefas`, `persistencia.tarefas_detalhe`, `persistencia.servicos`, `persistencia.run_keys`, `persistencia.wmi`, `persistencia.inicializar`, `logs.eventos_chave`, `logs.evtx.security`, `logs.evtx.system`, `logs.evtx.microsoft-windows-powershell_operational`, `logs.evtx.microsoft-windows-sysmon_operational`, `logs.evtx.microsoft-windows-windows_defender_operational`, `logs.evtx.microsoft-windows-terminalservices-localsessionmanager_operational`, `logs.evtx.application`, `logs.evtx.windows_powershell`, `logs.evtx.microsoft-windows-taskscheduler_operational`, `logs.evtx.microsoft-windows-terminalservices-remoteconnectionmanager_operational`, `logs.evtx.microsoft-windows-wmi-activity_operational`, `logs.evtx.microsoft-windows-bits-client_operational`, `logs.evtx.microsoft-windows-codeintegrity_operational`, `logs.evtx.microsoft-windows-windows_firewall_with_advanced_security_firewall`, `logs.evtx.microsoft-windows-applocker_exe_and_dll`, `logs.historico_powershell`, `arquivos.temporarios`

</details>

<details><summary>Artefatos no linux</summary>

`sistema.host`, `processos.proc`, `processos.isolamento`, `processos.ps`, `rede.conexoes_proc`, `rede.conexoes`, `processos.arquivos_abertos`, `sessoes.ativas`, `sistema.modulos`, `rede.interfaces`, `rede.rotas`, `rede.vizinhos`, `rede.firewall_nft`, `rede.firewall_iptables`, `rede.config`, `sistema.uname`, `sistema.release`, `sistema.uptime`, `sistema.montagens`, `sistema.disco`, `contas.arquivos`, `contas.ultimos_logins`, `contas.logins_falhos`, `contas.wtmp`, `contas.btmp`, `contas.lastlog`, `sistema.pacotes`, `docker.conteineres`, `docker.inspecao`, `docker.imagens`, `docker.redes`, `docker.volumes`, `docker.alteracoes`, `conteineres.camadas`, `docker.processos`, `docker.eventos`, `podman.inspecao`, `cri.pods`, `cri.conteineres`, `cri.inspecao`, `cri.inspecao_pods`, `cri.imagens`, `k8s.manifestos_estaticos`, `k8s.kubelet`, `persistencia.cron`, `persistencia.cron_alvos`, `persistencia.systemd_units`, `persistencia.systemd_arquivos`, `persistencia.systemd_timers`, `persistencia.systemd_locais`, `persistencia.preload`, `persistencia.ssh`, `persistencia.shell_rc`, `logs.historico_shell`, `logs.autenticacao`, `logs.sistema`, `logs.journal_recente`, `logs.dmesg`, `logs.k8s_auditoria`, `logs.kubelet`, `arquivos.temporarios`, `arquivos.bodyfile`

</details>

