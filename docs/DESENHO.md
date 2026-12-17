# Desenho da ferramenta pentefino-forense

## 1. Objetivo

Reduzir o tempo entre a detecção de um incidente em um endpoint e a decisão de contenção, coletando de forma padronizada, rápida e verificável os artefatos necessários à triagem, sem depender da experiência individual de quem executa a coleta.

## 2. Escopo

| Item | Dentro do escopo (v0.1) | Fora do escopo (por ora) |
|---|---|---|
| Sistemas | Windows 10/11 e Server 2016+; Linux com systemd ou SysV (Debian/Ubuntu, RHEL e derivados) | macOS |
| Tipo de coleta | *Live response*: estado volátil, configuração, persistência, logs e cópia seletiva de arquivos | Imagem de disco completa; captura de memória RAM |
| Execução | Local, manual, por analista com privilégio administrativo | Execução remota em massa (EDR, GPO, Ansible) |
| Análise | Gera dados estruturados (CSV/JSON/EVTX) para análise posterior | Análise automática, regras de detecção, linha do tempo |

## 3. Decisões de projeto

| Decisão | Escolha | Motivo |
|---|---|---|
| Linguagem | Go, com o mínimo de dependências externas (hoje cinco diretas: `yaml.v3`, `age`, `go-pkcs12`, `golang.org/x/crypto` e `golang.org/x/sys`), versões fixadas em `go.sum` e varridas pelo `govulncheck` | Gera binário único e estático para Windows e Linux a partir do mesmo código; não exige instalar interpretador no equipamento investigado (Python e PowerShell 7 não estão presentes por padrão), o que reduz a alteração do sistema (ISO/IEC 27037: minimizar o manuseio e a alteração da evidência). |
| Execução de comandos | Somente de diretórios confiáveis, com `PATH` fixo | Um atacante pode plantar `ps`, `netstat` ou `tasklist` falsos no `PATH`. |
| Coletores nativos | Processos e conexões lidos de `/proc` no Linux | Independência de ferramentas do sistema, que podem estar ausentes (contêineres, sistemas mínimos) ou adulteradas. |
| Integridade | SHA-256 por arquivo, calculado durante a gravação; manifesto e pacote com hash próprio | Permite provar que a evidência não mudou desde a coleta (NIST SP 800-86, seção 3.1; ISO/IEC 27037). |
| Ordem | Fixa, por volatilidade (RFC 3227) | O que se perde primeiro é coletado primeiro. |
| Perfis | `rapido` e `completo` | Equilibrar tempo de coleta e profundidade conforme a criticidade. |
| Artefatos | Definidos em YAML, embutidos no binário e personalizáveis por pasta externa | A equipe acrescenta ou desativa artefatos sem recompilar; os arquivos usados ficam no manifesto com hash, para que a coleta seja repetível por outro examinador (ISO/IEC 27037). |
| Idioma | Interface, nomes de arquivos e registro em português | Uso por equipes brasileiras e coerência com o Projeto de Aplicação. |

## 4. Arquitetura

```
cmd/pentefino/            interface de linha de comando (coletar, verificar, listar)
internal/collector/     definição dos artefatos e execução
  collector.go          tipos: Artifact, Profile, ordem de volatilidade
  runner.go             executa comandos, exportações e cópias; registra no manifesto
  native.go             coletores nativos: host, processos (/proc), varredura de pastas
  netconn.go            conexões de rede via /proc/net
  definicoes.go         leitura e validação das definições YAML
definicoes/             artefatos em YAML (linux/, windows/), embutidos no binário
internal/evidence/      integridade e custódia
  manifest.go           manifesto, SHA256SUMS, hash em fluxo
  custody.go            registro de cadeia de custódia
  archive.go            empacotamento .zip com hash
  verify.go             verificação posterior (pasta ou .zip)
```

Cada artefato é uma definição em YAML em `definicoes/<sistema>/<fase>.yaml`, com um destes tipos:

- **comando**: executa um comando e grava a saída padrão.
- **shell** / **powershell**: executa um script (`sh -c` ou Windows PowerShell 5.1), com saída opcional em CSV.
- **exportar**: executa uma ferramenta que grava o próprio arquivo (`wevtutil epl`, `reg save`).
- **arquivos**: copia arquivos que casam com padrões, preservando o caminho original e a data de modificação.
- **sombra**: copia arquivos bloqueados a partir de uma cópia de sombra (VSS) temporária.
- **nativo**: coletor escrito em Go.

Acrescentar um artefato é acrescentar uma definição; os testes garantem que IDs e destinos são únicos, que a ordem de volatilidade é respeitada e que a lista só muda de propósito (comparação com `internal/collector/testdata/`). O formato está em [DEFINICOES.md](DEFINICOES.md).

## 5. Fluxo da coleta

1. Valida caso e responsável (obrigatórios), detecta privilégio, calcula o SHA-256 do próprio executável.
2. Cria `HOST_CASO_DATAUTC/` no destino e inicia `coleta.log` com horário UTC.
3. Executa os artefatos na ordem de volatilidade, cada um com tempo limite e falha isolada.
4. Grava `manifesto.json` e `SHA256SUMS`; calcula o hash do manifesto.
5. Grava `cadeia_de_custodia.txt` com identificação, aquisição e integridade.
6. Empacota em `.zip`, grava `.zip.sha256` e exibe o hash para registro externo.

## 6. Aderência às normas

| Requisito | Fonte | Como a ferramenta atende |
|---|---|---|
| Coletar na ordem de volatilidade | RFC 3227, seção 2.1; NIST SP 800-86, seção 3.1 | Campo `Order` em cada artefato e execução sequencial ordenada |
| Registrar data, hora, responsável e ferramenta | ISO/IEC 27037 | Manifesto e registro de custódia, horários em UTC e fuso local |
| Preservar integridade com hash | NIST SP 800-86, seção 3.1; ISO/IEC 27037 | SHA-256 por arquivo, do manifesto, do pacote e da própria ferramenta |
| Minimizar alterações no sistema | ISO/IEC 27037 | Binário único, sem instalação, gravação em mídia externa, sem escrita no disco local além do destino escolhido |
| Usar ferramentas confiáveis | RFC 3227, seção 5; NIST SP 800-86, seção 3.1 | Executáveis só de diretórios do sistema; coletores nativos para processos e rede |
| Documentar o que não foi possível coletar | NIST SP 800-86, seção 3.1 | Status `indisponivel`, `ignorado` e `falha` no manifesto |
| Permitir verificação por terceiros | ISO/IEC 27037 (auditabilidade e repetibilidade) | Comando `verificar` e `SHA256SUMS` compatível com `sha256sum -c` |

## 7. Artefatos coletados

Gerado por `pentefino listar -markdown`. A coluna Fase segue a ordem de volatilidade, da mais volátil (1) para a menos volátil (6).

### Linux

| Fase | Artefato | Descrição | Perfil | Admin |
|---|---|---|---|---|
| 1. Memória e processos | `sistema.host` | Identificação do host, relógio e interfaces | rapido |  |
| 1. Memória e processos | `processos.proc` | Processos lidos de /proc, com hash do executável | rapido |  |
| 1. Memória e processos | `processos.isolamento` | Grupo de controle (cgroup) e espaços de nomes de cada processo: diz a que contêiner o processo pertence e se continua isolado | rapido |  |
| 1. Memória e processos | `processos.ps` | Árvore de processos (ps) | rapido |  |
| 1. Memória e processos | `rede.conexoes_proc` | Conexões lidas de /proc/net, com processo dono | rapido |  |
| 1. Memória e processos | `rede.conexoes` | Conexões e sockets em escuta, com processo (ss) | rapido |  |
| 1. Memória e processos | `processos.arquivos_abertos` | Arquivos e sockets abertos (lsof) | completo |  |
| 1. Memória e processos | `sessoes.ativas` | Usuários com sessão ativa | rapido |  |
| 1. Memória e processos | `sistema.modulos` | Módulos do kernel carregados | rapido |  |
| 2. Rede | `rede.interfaces` | Endereços das interfaces | rapido |  |
| 2. Rede | `rede.rotas` | Tabela de rotas | rapido |  |
| 2. Rede | `rede.vizinhos` | Tabela ARP/vizinhos | rapido |  |
| 2. Rede | `rede.firewall_nft` | Regras de firewall (nftables) | rapido | sim |
| 2. Rede | `rede.firewall_iptables` | Regras de firewall (iptables) | rapido | sim |
| 2. Rede | `rede.config` | hosts, resolv.conf e nsswitch | rapido |  |
| 3. Sistema e contas | `sistema.uname` | Kernel e versão | rapido |  |
| 3. Sistema e contas | `sistema.release` | Distribuição | rapido |  |
| 3. Sistema e contas | `sistema.uptime` | Tempo ligado e carga | rapido |  |
| 3. Sistema e contas | `sistema.montagens` | Sistemas de arquivos montados | rapido |  |
| 3. Sistema e contas | `sistema.disco` | Uso de disco | rapido |  |
| 3. Sistema e contas | `contas.arquivos` | passwd, group e sudoers | rapido |  |
| 3. Sistema e contas | `contas.ultimos_logins` | Últimos logins (wtmp) | rapido |  |
| 3. Sistema e contas | `contas.logins_falhos` | Logins falhos (btmp) | rapido | sim |
| 3. Sistema e contas | `contas.wtmp` | Registros binários de sessão: wtmp (logins, logouts e inicializações) e utmp (sessões abertas) | rapido |  |
| 3. Sistema e contas | `contas.btmp` | Registro binário das tentativas de login com falha (btmp) | rapido | sim |
| 3. Sistema e contas | `contas.lastlog` | Último login por conta | rapido |  |
| 3. Sistema e contas | `sistema.pacotes` | Pacotes instalados | rapido |  |
| 3. Sistema e contas | `docker.conteineres` | Contêineres do Docker, inclusive os parados | rapido | sim |
| 3. Sistema e contas | `docker.inspecao` | Configuração completa de cada contêiner (docker inspect): imagem, comando, montagens, privilégios e rede | rapido | sim |
| 3. Sistema e contas | `docker.imagens` | Imagens do Docker, com identificador completo | rapido | sim |
| 3. Sistema e contas | `docker.redes` | Redes do Docker | rapido | sim |
| 3. Sistema e contas | `docker.volumes` | Volumes do Docker | rapido | sim |
| 3. Sistema e contas | `docker.alteracoes` | O que mudou na camada gravável de cada contêiner em relação à imagem (docker diff): arquivo novo, alterado ou apagado | rapido | sim |
| 3. Sistema e contas | `conteineres.camadas` | Camada gravável de cada contêiner em execução, de qualquer runtime: o que foi criado, alterado ou apagado depois da imagem, com modo, data e SHA-256 do que pode ser executado | rapido | sim |
| 3. Sistema e contas | `docker.processos` | Processos de cada contêiner em execução, com o PID na máquina (docker top) | rapido | sim |
| 3. Sistema e contas | `docker.eventos` | Eventos do Docker que o serviço ainda guarda (criação, início, exec, parada), em JSON | rapido | sim |
| 3. Sistema e contas | `podman.inspecao` | Configuração completa de cada contêiner do Podman (podman inspect) | rapido | sim |
| 3. Sistema e contas | `cri.pods` | Pods do nó vistos pelo runtime (containerd ou CRI-O), em JSON (crictl pods) | rapido | sim |
| 3. Sistema e contas | `cri.conteineres` | Contêineres do nó vistos pelo runtime, inclusive os parados, em JSON (crictl ps) | rapido | sim |
| 3. Sistema e contas | `cri.inspecao` | Configuração completa de cada contêiner do runtime (crictl inspect): imagem, comando, montagens, privilégios | rapido | sim |
| 3. Sistema e contas | `cri.inspecao_pods` | Configuração de cada pod no runtime (crictl inspectp): espaços de nomes da máquina, rótulos e anotações | rapido | sim |
| 3. Sistema e contas | `cri.imagens` | Imagens guardadas no runtime do nó (crictl images) | rapido | sim |
| 3. Sistema e contas | `k8s.manifestos_estaticos` | Manifestos de pods estáticos do nó: o kubelet executa o que estiver nesta pasta, sem passar pelo servidor da API | rapido |  |
| 3. Sistema e contas | `k8s.kubelet` | Configuração do kubelet (autenticação anônima, porta de leitura, pasta de pods estáticos). Não copia chaves nem credenciais | rapido |  |
| 4. Persistência | `persistencia.cron` | Crontabs do sistema e de usuários | rapido |  |
| 4. Persistência | `persistencia.cron_alvos` | Arquivos executados pelos agendamentos do cron: data, hash e, nos scripts, o conteúdo | rapido |  |
| 4. Persistência | `persistencia.systemd_units` | Unidades systemd ativas | rapido |  |
| 4. Persistência | `persistencia.systemd_arquivos` | Unidades systemd habilitadas | rapido |  |
| 4. Persistência | `persistencia.systemd_timers` | Timers systemd | rapido |  |
| 4. Persistência | `persistencia.systemd_locais` | Unidades criadas localmente (/etc e usuários) | rapido |  |
| 4. Persistência | `persistencia.preload` | ld.so.preload (indício de rootkit em userland) | rapido |  |
| 4. Persistência | `persistencia.ssh` | authorized_keys e configuração do sshd | rapido |  |
| 4. Persistência | `persistencia.shell_rc` | Arquivos de inicialização de shell | rapido |  |
| 5. Logs e execução | `logs.historico_shell` | Histórico de comandos dos usuários | rapido |  |
| 5. Logs e execução | `logs.autenticacao` | Logs de autenticação | rapido |  |
| 5. Logs e execução | `logs.sistema` | Logs gerais do sistema | rapido |  |
| 5. Logs e execução | `logs.web` | Logs de servidores web | completo |  |
| 5. Logs e execução | `logs.journal_recente` | Journal dos últimos 7 dias | rapido |  |
| 5. Logs e execução | `logs.dmesg` | Mensagens do kernel | rapido |  |
| 5. Logs e execução | `logs.k8s_auditoria` | Log de auditoria do servidor da API do Kubernetes, quando o nó é do plano de controle e a auditoria está ligada | rapido | sim |
| 5. Logs e execução | `logs.kubelet` | Registro do kubelet e do runtime de contêineres nos últimos 7 dias (journal) | rapido | sim |
| 6. Arquivos e registro | `arquivos.temporarios` | Arquivos em /tmp, /var/tmp e /dev/shm, com hash | rapido |  |
| 6. Arquivos e registro | `arquivos.web` | Arquivos das pastas de sites (Apache, Nginx), com data e hash, para achar webshell e página alterada | completo |  |
| 6. Arquivos e registro | `arquivos.suid` | Binários SUID/SGID | completo |  |
| 6. Arquivos e registro | `arquivos.modificados_7d` | Executáveis modificados nos últimos 7 dias em diretórios de sistema | completo |  |
| 6. Arquivos e registro | `arquivos.bodyfile` | Datas (acesso, modificação, mudança e criação), dono e permissões dos arquivos de sistema, no formato bodyfile do Sleuth Kit (mactime) | rapido |  |
| 6. Arquivos e registro | `arquivos.bodyfile_usuarios` | Bodyfile das pastas dos usuários e de aplicações (/home, /opt, /srv, /var/www) | completo |  |
| 6. Arquivos e registro | `navegadores.historico` | Histórico e downloads do Chrome, Chromium, Edge, Brave e Firefox de cada usuário | completo |  |

### Windows

| Fase | Artefato | Descrição | Perfil | Admin |
|---|---|---|---|---|
| 1. Memória e processos | `sistema.host` | Identificação do host, relógio e interfaces | rapido |  |
| 1. Memória e processos | `processos.cim` | Processos com linha de comando, pai e hash do executável | rapido |  |
| 1. Memória e processos | `sistema.modulos_kernel` | Módulos do kernel carregados (kernel, HAL e drivers), com base e tamanho | rapido |  |
| 1. Memória e processos | `processos.tasklist` | Processos com usuário e janela (tasklist /v) | rapido |  |
| 1. Memória e processos | `processos.servicos` | Serviços hospedados por processo (tasklist /svc) | rapido |  |
| 1. Memória e processos | `rede.conexoes` | Conexões de rede com PID | rapido |  |
| 1. Memória e processos | `rede.conexoes_binario` | Conexões de rede com executável (netstat -b) | rapido | sim |
| 1. Memória e processos | `sessoes.usuarios` | Sessões de usuário (query user) | rapido |  |
| 1. Memória e processos | `sessoes.smb_entrada` | Sessões SMB de entrada | rapido | sim |
| 2. Rede | `rede.dns_cache` | Cache de DNS | rapido |  |
| 2. Rede | `rede.arp` | Tabela ARP | rapido |  |
| 2. Rede | `rede.rotas` | Tabela de rotas | rapido |  |
| 2. Rede | `rede.interfaces` | Configuração IP | rapido |  |
| 2. Rede | `rede.unidades_mapeadas` | Unidades de rede mapeadas | rapido |  |
| 2. Rede | `rede.compartilhamentos` | Compartilhamentos locais | rapido |  |
| 2. Rede | `rede.firewall` | Estado do firewall | rapido |  |
| 2. Rede | `rede.firewall_regras` | Regras do firewall | completo |  |
| 2. Rede | `rede.hosts` | Arquivo hosts | rapido |  |
| 3. Sistema e contas | `sistema.systeminfo` | Informações do sistema e hotfixes | rapido |  |
| 3. Sistema e contas | `sistema.instalacao` | Data de instalação do Windows, em UTC | rapido |  |
| 3. Sistema e contas | `contas.usuarios_locais` | Contas locais | rapido |  |
| 3. Sistema e contas | `contas.administradores` | Membros do grupo Administradores | rapido |  |
| 3. Sistema e contas | `contas.whoami` | Contexto de execução da coleta | rapido |  |
| 3. Sistema e contas | `sistema.programas` | Programas instalados | rapido |  |
| 3. Sistema e contas | `sistema.defender` | Status, exclusões e detecções do Microsoft Defender | rapido |  |
| 4. Persistência | `persistencia.tarefas` | Tarefas agendadas | rapido |  |
| 4. Persistência | `persistencia.tarefas_detalhe` | Tarefas agendadas com ações e última execução | rapido |  |
| 4. Persistência | `persistencia.servicos` | Serviços e binários | rapido |  |
| 4. Persistência | `persistencia.run_keys` | Chaves Run/RunOnce, Winlogon e Session Manager | rapido |  |
| 4. Persistência | `persistencia.wmi` | Assinaturas de eventos WMI | rapido | sim |
| 4. Persistência | `persistencia.inicializar` | Pastas Inicializar (Startup) | rapido |  |
| 5. Logs e execução | `logs.eventos_chave` | Eventos-chave dos últimos 30 dias (logon, contas, serviços, PowerShell, Defender) em CSV | rapido | sim |
| 5. Logs e execução | `logs.evtx.security` | Log de eventos Security | rapido | sim |
| 5. Logs e execução | `logs.evtx.system` | Log de eventos System | rapido | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-powershell_operational` | Log de eventos Microsoft-Windows-PowerShell/Operational | rapido | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-sysmon_operational` | Log de eventos Microsoft-Windows-Sysmon/Operational | rapido | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-windows_defender_operational` | Log de eventos Microsoft-Windows-Windows Defender/Operational | rapido | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-terminalservices-localsessionmanager_operational` | Log de eventos Microsoft-Windows-TerminalServices-LocalSessionManager/Operational | rapido | sim |
| 5. Logs e execução | `logs.evtx.application` | Log de eventos Application | completo | sim |
| 5. Logs e execução | `logs.evtx.windows_powershell` | Log de eventos Windows PowerShell | completo | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-taskscheduler_operational` | Log de eventos Microsoft-Windows-TaskScheduler/Operational | completo | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-terminalservices-remoteconnectionmanager_operational` | Log de eventos Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational | completo | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-wmi-activity_operational` | Log de eventos Microsoft-Windows-WMI-Activity/Operational | completo | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-bits-client_operational` | Log de eventos Microsoft-Windows-Bits-Client/Operational (downloads via BITS), usado pelas regras Sigma | completo | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-codeintegrity_operational` | Log de eventos Microsoft-Windows-CodeIntegrity/Operational (drivers e binários bloqueados ou sem assinatura), usado pelas regras Sigma | completo | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-windows_firewall_with_advanced_security_firewall` | Log de eventos Microsoft-Windows-Windows Firewall With Advanced Security/Firewall (alterações de regras do firewall), usado pelas regras Sigma | completo | sim |
| 5. Logs e execução | `logs.evtx.microsoft-windows-applocker_exe_and_dll` | Log de eventos Microsoft-Windows-AppLocker/EXE and DLL (execuções permitidas e bloqueadas pelo AppLocker), usado pelas regras Sigma | completo | sim |
| 5. Logs e execução | `logs.historico_powershell` | Histórico PSReadLine dos usuários | rapido |  |
| 5. Logs e execução | `logs.iis` | Logs de acesso do IIS (requisições ao servidor web) | completo | sim |
| 5. Logs e execução | `execucao.prefetch` | Arquivos Prefetch (evidência de execução) | rapido | sim |
| 6. Arquivos e registro | `ntfs.mft` | $MFT do volume do sistema, lida do disco em modo bruto | completo | sim |
| 6. Arquivos e registro | `ntfs.usnjrnl` | Diário de alterações do NTFS ($UsnJrnl:$J): criação, renomeação e exclusão de arquivos | completo | sim |
| 6. Arquivos e registro | `ntfs.logfile` | Log de transações do NTFS ($LogFile) | completo | sim |
| 6. Arquivos e registro | `registro.usuarios_amcache` | NTUSER.DAT, UsrClass.dat e Amcache.hve com seus logs de transação, lidos do NTFS em modo bruto (sem cópia de sombra) | rapido | sim |
| 6. Arquivos e registro | `arquivos.bloqueados` | Arquivos bloqueados (SRUM e logs dos hives do sistema) via cópia de sombra temporária | completo | sim |
| 6. Arquivos e registro | `arquivos.recentes` | Atalhos de arquivos recentes e Jump Lists dos usuários (arquivos e pastas abertos, inclusive em mídia removível e na rede) | rapido |  |
| 6. Arquivos e registro | `navegadores.historico` | Histórico e downloads do Chrome, Edge, Brave e Firefox de cada usuário, lidos do NTFS em modo bruto (os bancos ficam bloqueados com o navegador aberto) | completo | sim |
| 6. Arquivos e registro | `registro.system` | Hive HKLM\SYSTEM (Shimcache, BAM, serviços, USB) | rapido | sim |
| 6. Arquivos e registro | `registro.software` | Hive HKLM\SOFTWARE | completo | sim |
| 6. Arquivos e registro | `registro.sam` | Hive HKLM\SAM | completo | sim |
| 6. Arquivos e registro | `registro.security` | Hive HKLM\SECURITY | completo | sim |
| 6. Arquivos e registro | `arquivos.web` | Arquivos das pastas de sites (IIS, XAMPP), com data e hash, para achar webshell e página alterada | completo |  |
| 6. Arquivos e registro | `arquivos.temporarios` | Arquivos em pastas temporárias e públicas, com hash | rapido |  |

## 8. Plano de validação em laboratório (ação 3 do 5W2H, Processo 1)

O roteiro executável, com scripts de simulação, conferência automática e planilha de métricas, está em [lab/ROTEIRO.md](../lab/ROTEIRO.md). Esta seção resume o plano original.

**Ambiente**: VMs isoladas, sem acesso à rede corporativa: Windows 11, Windows Server 2022, Ubuntu 24.04 e Rocky Linux 9.

**Cenários simulados** (comportamentos benignos que imitam técnicas MITRE ATT&CK):

| Cenário | Técnica ATT&CK | Evidência esperada |
|---|---|---|
| Chave Run apontando para script em `%TEMP%` | T1547.001 | `persistencia/run_keys.csv`, `arquivos/temporarios.csv` |
| Tarefa agendada criada via `schtasks` | T1053.005 | `persistencia/tarefas.csv`, EVTX TaskScheduler (perfil completo) |
| Serviço novo com binário fora de `System32` | T1543.003 | `persistencia/servicos.csv`, EVTX System (evento 7045) |
| Comando PowerShell codificado | T1059.001 | EVTX PowerShell/Operational (4104), log clássico do PowerShell (evento 400, com a linha de comando), histórico PSReadLine |
| Exclusão adicionada ao Defender | T1562.001 | `sistema/defender.txt` |
| Crontab e unidade systemd maliciosas | T1053.003, T1543.002 | `persistencia/` |
| Chave SSH adicionada a `authorized_keys` | T1098.004 | `arquivos/root/.ssh/authorized_keys` |
| Processo rodando a partir de binário apagado em `/dev/shm` | T1070.004 | `processos_proc.csv` com `exe_apagado=true` e hash |
| Conexão reversa (netcat) a host do laboratório | T1059.004 | `rede/conexoes_proc.csv` com PID e processo |

**Métricas**: tempo de coleta por perfil; percentual de cenários detectáveis a partir da coleta; artefatos com falha; verificação íntegra após transporte; adulteração proposital detectada pelo `verificar`.

## 9. Próximas versões

- Integração opcional com captura de RAM (WinPmem/AVML) antes da coleta.
- Leitura de NTFS bruto para `$MFT`, `Amcache.hve`, `NTUSER.DAT` e `UsrClass.dat`.
- Relatório HTML de triagem com destaques (processos sem assinatura, executáveis em pastas temporárias, binários apagados, persistências recentes).
- Arquivo de configuração para a equipe acrescentar artefatos sem recompilar.
- Assinatura digital do binário e do pacote de evidência.
