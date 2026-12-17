# Roteiro do laboratório de validação

Este roteiro valida, em ambiente controlado, se o **Pente-fino Forense** revela as técnicas de ataque mais comuns em endpoints Windows e Linux. Ele corresponde à ação 3 do plano de ação (5W2H) do Processo 1 do Projeto de Aplicação, "validar o coletor em laboratório", e produz as métricas e evidências usadas no relatório.

> [!CAUTION]
> Os scripts **alteram o sistema** (criam contas, serviços, tarefas e chaves de registro). Use somente em **máquinas virtuais de laboratório**, isoladas da rede corporativa e com snapshot. Nenhum cenário executa código malicioso: os scripts só deixam os vestígios que um atacante deixaria.

## 1. Objetivo e perguntas de validação

| # | Pergunta | Como é medida |
|---|---|---|
| P1 | A coleta revela as técnicas de ataque mais usadas? | Taxa de detecção = cenários detectados ÷ cenários simulados |
| P2 | A coleta gera falsos positivos? | Cenários "detectados" na coleta de linha de base, feita antes da simulação (o esperado é zero) |
| P3 | A coleta é rápida o bastante para a triagem? | Duração por perfil (`rapido` e `completo`), tirada do manifesto |
| P4 | A coleta é confiável? | Artefatos com status `falha` ou `parcial` |
| P5 | A integridade se mantém e a adulteração é detectada? | `verificar` íntegro após o transporte; `verificar` acusa um arquivo alterado de propósito |

## 2. Ambiente

| Máquina | Sistema | Recursos sugeridos | Função |
|---|---|---|---|
| VM-WIN | Windows 11 ou Windows 10 22H2 | 2 vCPU, 4 GB, 60 GB | Endpoint Windows de usuário |
| VM-SRV (opcional) | Windows Server 2022 (avaliação gratuita) | 2 vCPU, 4 GB, 60 GB | Servidor Windows |
| VM-LNX | Ubuntu 24.04 LTS | 2 vCPU, 2 GB, 25 GB | Servidor Linux (Debian/Ubuntu) |
| VM-RHEL (opcional) | Rocky Linux 9 | 2 vCPU, 2 GB, 25 GB | Servidor Linux (RHEL) |

- Hipervisor: VirtualBox, VMware Workstation Player ou Hyper-V, todos gratuitos para este uso.
- Imagens de avaliação do Windows: [Microsoft Evaluation Center](https://www.microsoft.com/evalcenter).
- Rede das VMs: **somente host** (host-only) ou NAT sem compartilhamento de pastas com o computador real.
- Um **disco virtual extra** ou pasta compartilhada de leitura e escrita faz o papel do "pendrive" de coleta.
- Opcional, mas recomendado no Windows: instalar o [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) com uma configuração pública (ex.: SwiftOnSecurity) para avaliar também o log do Sysmon.

## 3. Cenários simulados

### Windows (`lab/windows/simular.ps1`)

| ID | Técnica (MITRE ATT&CK) | O que o script faz | Onde deve aparecer na coleta |
|---|---|---|---|
| W1 | T1074.001 Staging local | Cria `C:\Users\Public\pentefino-lab\payload.ps1` | `arquivos/temporarios.csv` |
| W2 | T1547.001 Chave Run | Cria o valor `PentefinoLab` em `HKLM\...\Run` | `persistencia/run_keys.csv` |
| W3 | T1053.005 Tarefa agendada | Registra a tarefa `PentefinoLab` | `persistencia/tarefas.csv` |
| W4 | T1543.003 Serviço Windows | Cria o serviço `PentefinoLab` com binário em pasta pública | `persistencia/servicos.csv`, evento 7045 em `System.evtx` |
| W5 | T1059.001 PowerShell | Executa `powershell -EncodedCommand` com o *script block logging* ligado | Evento 4104 em `PowerShell_Operational.evtx`; achado "PowerShell iniciado com comando codificado", tirado do evento 400 de `Windows_PowerShell.evtx` |
| W6 | T1562.001 Desativar defesas | Adiciona `C:\PentefinoLab` às exclusões do Defender | `sistema/defender.txt` |
| W7 | T1571 Porta não padrão | Processo escutando em `127.0.0.1:4444` | `rede/netstat_ano.txt` |
| W8 | T1546.003 Assinatura WMI | Cria filtro, consumidor e vínculo `PentefinoLab` (o filtro nunca dispara) | `persistencia/wmi_subscriptions.txt` |
| W9 | T1136.001 Conta local | Cria `labpentefino` e a coloca em Administradores | `contas/administradores.csv` |
| W10 | T1071.004 DNS | Consulta `pentefino-lab.example.com` | `rede/dns_cache.txt` |
| W11 | T1110 Força bruta | 3 logins com falha como `labpentefino-falso` | Evento 4625 em `Security.evtx` |
| W12 | T1070.004 Remoção de indícios | Cria, executa e apaga `pentefino-lab-apagado.exe` | `$UsnJrnl:$J` (perfil completo); `usn.csv` e achado na análise |
| W13 | T1005 Dados do sistema local | Cria o atalho recente `PENTEFINO-LAB documento-lab.lnk` | `arquivos/C/Users/*/AppData/Roaming/Microsoft/Windows/Recent/`; `arquivos_recentes.csv` |
| W15 | T1505.003 Webshell | Cria `C:\inetpub\wwwroot\pentefino-lab.aspx`, que só imprime um texto | `arquivos/web.csv` (perfil completo ou `servidor-web`); achado na análise |
| W16 | T1070.006 Datas adulteradas | Copia um programa para `pentefino-lab-datas.exe` e troca as datas dele para 01/03/2019 | `ntfs/MFT` (perfil completo ou `ransomware`); achado "Datas possivelmente adulteradas" na análise |
| W17 | T1486 Dados cifrados (ransomware) | Cria 300 arquivos de teste em 12 pastas de `pentefino-lab\cifragem`, renomeia todos para `.pentefinolab` e deixa `LEIA-ME-PENTEFINO-LAB.txt` em cada pasta (nada é cifrado) | `$UsnJrnl:$J` (perfil completo ou `ransomware`); achado crítico e seção "Alcance da cifragem" na análise |
| W18 | T1041 Exfiltração | Copia o `curl.exe` para `pentefino-lab-envio.exe` e envia 150 MB de zeros para outra máquina do laboratório (opcional: precisa de `PENTEFINO_LAB_DESTINO`; ainda não exercitado em VM) | `Windows/System32/sru/SRUDB.dat` (perfil completo); `uso_de_rede.csv`, seção "Uso de rede por programa" e achado na análise |
| W14 | T1105 Transferência de ferramenta | Cria um histórico do Chrome com o download de `ferramenta-lab.exe` (precisa de Python; nada é baixado) | `.../Google/Chrome/User Data/Default/History` (perfil completo); `navegacao.csv` |

### Linux (`lab/linux/simular.sh`)

| ID | Técnica (MITRE ATT&CK) | O que o script faz | Onde deve aparecer na coleta |
|---|---|---|---|
| L1 | T1053.003 Cron | Cria `/etc/cron.d/pentefino-lab` | `arquivos/etc/cron.d/pentefino-lab` |
| L2 | T1543.002 Serviço systemd | Cria e ativa `pentefino-lab.service` | `arquivos/etc/systemd/system/`, `persistencia/systemd_units.txt` |
| L3 | T1098.004 Chave SSH | Acrescenta uma chave (sem par privado) a `/root/.ssh/authorized_keys` | `arquivos/root/.ssh/authorized_keys` |
| L4 | T1070.004 Remoção de indícios | Roda um binário a partir de `/dev/shm` e o apaga | `processos/processos_proc.csv` com `exe_apagado=true` e hash |
| L5 | T1571 Porta não padrão | Serviço escutando em `127.0.0.1:4444` | `rede/conexoes_proc.csv` |
| L6 | T1136.001 Conta local | Cria `labpentefino` (bloqueada) nos grupos `sudo`/`wheel` | `arquivos/etc/passwd`, `arquivos/etc/group` |
| L7 | T1074.001 Staging local | Cria `/tmp/.pentefino-lab/payload.sh` | `arquivos/temporarios.csv` |
| L8 | T1548.001 SUID | Cópia de `id` com bit SUID em `/var/tmp` | `arquivos/suid_sgid.txt` |
| L9 | T1110 Força bruta | 3 falhas de login do sshd no log de autenticação | `auth.log`/`secure` ou `logs/journal_7d.txt` |
| L10 | T1105 Transferência de ferramenta | Cria um histórico do Firefox, com os dados ainda no `-wal`, com o download de `ferramenta-lab.sh` (precisa de Python) | `arquivos/home/labpentefino/.mozilla/firefox/*/places.sqlite` (perfil completo); `navegacao.csv` |
| L11 | T1611 Escape para o hospedeiro | Cria (sem iniciar) o contêiner `pentefino-lab`, privilegiado e com `/` montada, a partir de uma imagem vazia (precisa de Docker) | `docker/inspecao.json`; achado na análise |
| L13 | T1505.003 Webshell | Cria `/var/www/html/pentefino-lab.php`, que só imprime um texto | `arquivos/web.csv` (perfil completo ou `servidor-web`); achado na análise |
| L14 | T1053.003 Cron | Cria `/etc/cron.d/pentefino-lab-script`, com horário que nunca chega (30 de fevereiro), chamando o script `/usr/local/bin/pentefino-lab-atualiza.sh` (que só imprime o texto de um shell reverso) e o arquivo do L7 em `/tmp` | `persistencia/cron_alvos.jsonl`; dois achados na análise |
| L12 | T1027 Ofuscação | Liga uma regra de auditoria para `execve` e roda `base64 -d` (precisa do auditd) | `arquivos/var/log/audit/audit.log`; `auditd_execucoes.csv` e achado na análise |

## 4. Procedimento

Repita para cada VM. Anote os tempos e resultados na planilha da seção 6.

**Preparação**
1. Instale o sistema, aplique as atualizações e desligue a VM.
2. Tire o snapshot **"limpo"**.
3. Ligue a VM e copie para o disco de coleta: o executável do Pente-fino Forense (da [release](https://github.com/DanielDz21/pentefino-forense/releases)) e a pasta `lab/`.
4. Confira o hash do executável com o `SHA256SUMS` da release.

**Linha de base**

5. Rode a coleta antes de simular qualquer coisa:
   ```powershell
   # Windows (PowerShell como administrador)
   E:\pentefino_windows_amd64.exe coletar -caso LAB-BASE -responsavel "Daniel" -perfil completo -saida E:\coletas
   ```
   ```bash
   # Linux
   sudo /mnt/coleta/pentefino_linux_amd64 coletar -caso LAB-BASE -responsavel "Daniel" -perfil completo -saida /mnt/coleta/coletas
   ```

**Simulação e coleta**

6. Execute a simulação:
   ```powershell
   powershell -ExecutionPolicy Bypass -File E:\lab\windows\simular.ps1 -EstouNoLaboratorio
   ```
   ```bash
   sudo sh /mnt/coleta/lab/linux/simular.sh --sim-estou-no-laboratorio
   ```
7. Rode a coleta **rápida** (caso `LAB-RAPIDO`) e depois a **completa** (caso `LAB-COMPLETO`), com os mesmos comandos do passo 5.
8. Desligue a VM e volte ao snapshot "limpo". Se preferir manter a VM, use `limpar.ps1` ou `limpar.sh`.

**Análise** (no seu computador, com Python 3.8 ou superior)

9. Verifique a integridade das três coletas:
   ```bash
   pentefino verificar coletas/<pacote>.zip
   ```
10. Confira os cenários:
    ```bash
    python3 lab/conferir.py coletas/<LAB-BASE>.zip       # esperado: 0 detectados
    python3 lab/conferir.py coletas/<LAB-RAPIDO>.zip
    python3 lab/conferir.py coletas/<LAB-COMPLETO>.zip --markdown > resultado.md
    ```
11. **Teste de adulteração:** extraia a coleta completa, altere uma linha de qualquer arquivo e rode `pentefino verificar` na pasta. O resultado deve acusar `hash divergente`.

## 5. Critérios de aceitação

| Critério | Meta |
|---|---|
| Taxa de detecção no perfil completo | 100% dos cenários aplicáveis ao sistema |
| Falsos positivos na linha de base | 0 |
| Duração do perfil rápido | até 5 minutos |
| Duração do perfil completo | até 15 minutos |
| Artefatos com `falha` | 0. Os itens `indisponivel` devem ter justificativa, como o Sysmon não instalado |
| Integridade | `verificar` íntegro em todas as coletas e adulteração detectada no teste do passo 11 |

Notas de interpretação:
- No perfil **rápido**, os cenários W4 (só pelo evento 7045), L8 (SUID) e as hives do registro não são coletados por definição. Registre a diferença entre perfis; ela é um resultado em si.
- W14, W18, L10, L11 e L12 são opcionais: o script avisa quando falta Python, Docker, auditd ou, no W18, uma segunda máquina para receber o envio (`PENTEFINO_LAB_DESTINO`), e o cenário não conta como aplicável.
- W11 depende da auditoria de falhas de logon, que o script liga. Em ambientes corporativos ela costuma vir da GPO, o que vale citar no relatório como requisito de configuração (Processo 2, logs).

## 6. Planilha de resultados

| VM | Perfil | Duração | ok | parcial | falha | indisponível | Detectados | Falsos positivos | Verificar íntegro | Adulteração detectada |
|---|---|---|---|---|---|---|---|---|---|---|
| VM-WIN | base | | | | | | — | | | — |
| VM-WIN | rápido | | | | | | /11 | — | | — |
| VM-WIN | completo | | | | | | /11 | — | | |
| VM-LNX | base | | | | | | — | | | — |
| VM-LNX | rápido | | | | | | /9 | — | | — |
| VM-LNX | completo | | | | | | /9 | — | | |

A duração e as contagens por status aparecem na primeira linha da saída do `conferir.py`, e também no `cadeia_de_custodia.txt` de cada coleta.

## 7. Evidências para o relatório

Guarde, para cada VM:
- O `resultado.md` do perfil completo (tabela de cenários × evidência).
- O `cadeia_de_custodia.txt` e o hash do pacote de cada coleta.
- Capturas de tela da simulação, da coleta e do `verificar` (íntegro e com adulteração).
- Um ou dois trechos de evidência, como a linha do processo com binário apagado (L4) ou o evento 4104 com o comando decodificado (W5).

## 8. Validação automática (GitHub Actions)

O workflow [`laboratorio.yml`](../.github/workflows/laboratorio.yml) executa este mesmo roteiro (linha de base, simulação, coleta, conferência e limpeza) em máquinas descartáveis com Windows Server e Ubuntu, a cada mudança no coletor ou nos cenários. A tabela de resultados aparece no resumo de cada execução, na aba **Actions**. Isso não substitui o laboratório com Windows 10/11 de usuário, mas garante que nenhuma alteração no código quebre a detecção.

### Sem a CI: o mesmo roteiro em máquina virtual local

Com o GitHub Actions parado, o roteiro do Windows roda em máquinas virtuais na máquina de desenvolvimento, sem rede, montadas e conduzidas por `lab/vm` (passo a passo em [lab/vm/LEIAME.md](vm/LEIAME.md)): instalação limpa do ISO de avaliação, coleta de base, simulação, coleta rápida e completa, e depois, fora da máquina, `lab/vm/conferir.sh`. Os testes do Go (`go vet` e `go test ./...`) rodam dentro do mesmo Windows.

Resultado em 14/12/2026:

| | Windows 10 Enterprise 22H2 | Windows 11 Enterprise 24H2 |
|---|---|---|
| Os três pacotes no `pentefino verificar` (rodado no Linux) | íntegros | íntegros |
| Cenários vistos na linha de base | 0 de 18 | 0 de 18 |
| Achados na máquina limpa | 7 informativos e 2 médios, nenhum alto | 10, todos informativos |
| Cenários vistos na coleta rápida | 11 de 18 | 11 de 18 |
| Cenários vistos na coleta completa | 15 de 18 | 15 de 18 |
| Achados depois da simulação, com a linha de base | 1 crítica, 11 altas, 23 médias | 1 crítica, 10 altas, 19 médias |
| Coleta completa | cerca de 7 minutos, 51 MB | cerca de 8 minutos |
| `go vet ./...` e `go test ./...` dentro do Windows | passam (26 pacotes) | passam (26 pacotes) |

Os dois achados médios da máquina limpa do Windows 10 são "Serviço instalado" de dois drivers que o próprio Windows instalou ao ligar (o da placa de rede da máquina virtual e o WPD), mais de uma hora depois da instalação do sistema, fora da janela em que isso é tratado como obra do instalador. Numa rodada feita dentro dessa hora, os 9 achados saíram informativos.

Os três cenários que faltam não chegam a acontecer nessas máquinas: W10 (a consulta DNS não fica no cache sem um servidor que responda), W14 (pede Python) e W18 (pede uma segunda máquina). Os cenários W12, W16 e W17 e as regras `win.usn.executado_apagado`, `win.evasao.datas_adulteradas` e `win.ransomware.cifragem_em_massa` foram vistos aqui pela primeira vez num Windows de verdade.

Conferência dos leitores com as ferramentas de Eric Zimmerman, sobre os arquivos coletados da própria máquina (`lab/vm/tarefas/conferencia.cmd` e, fora dela, `lab/conferir_ez.py`), em 14/12/2026:

| Comparação | Windows 10 22H2 | Windows 11 24H2 |
|---|---|---|
| Prefetch x PECmd | 82 arquivos, iguais | 93 arquivos, iguais |
| Shimcache x AppCompatCacheParser | 80 entradas, iguais | 140 entradas, iguais |
| Amcache x AmcacheParser | 22 arquivos, iguais | 38 arquivos, iguais |
| EVTX Security e System x EvtxECmd | 732 e 273 eventos, iguais | 932 e 367 eventos, iguais |
| Diário USN x MFTECmd | 67.827 registros, iguais | 133.665 registros, iguais |
| Atalhos x LECmd | 37, iguais | 28, iguais |
| Jump Lists x JLECmd | 6 itens, iguais | 6 itens, iguais |
| SRUM x SrumECmd | banco sem amostras nos dois lados | 45 amostras de aplicativo, iguais; nenhuma de rede |
| Bodyfile da `$MFT` x MFTECmd | 104.369 registros, iguais | 117.339 registros, iguais |
| Datas do `$FILE_NAME` x MFTECmd | 104.336 registros, iguais | 117.111 registros, iguais |

A conferência achou um defeito: o leitor ESE recusava o `SRUDB.dat` do Windows 11, e o SRUM saía vazio lá (corrigido). Não ficou provado: SRUM com amostras de rede (as máquinas não têm rede) e Jump Lists e atalhos de uso real (a máquina limpa só tem os de fábrica).

O que as máquinas virtuais mostraram e foi corrigido: o coletor acusava como suspeito o PowerShell que ele mesmo abre; contas e serviços criados pelo instalador do Windows viravam alerta alto; no Windows 11 o pacote era reprovado no `verificar` fora do Windows, por a pasta do sistema aparecer com duas grafias (`C:\WINDOWS` e `C:\Windows`); e um teste do cache de reputação exigia permissão de arquivo que o Windows não tem.

### Contenção (`pentefino conter`)

A contenção é provada à parte, porque mexe na máquina: no Linux por `lab/contencao` (um espaço de rede separado e um contêiner sem rede; ver [contencao/LEIAME.md](contencao/LEIAME.md)) e no Windows por `lab/vm/tarefas/contencao.cmd`, na máquina virtual descartável. Cada roteiro aplica as medidas, confere o efeito no próprio sistema, desfaz e confere de novo. Resultado em 15/12/2026:

| | Linux (kernel 7.2, nftables) | Windows 10 22H2 | Windows 11 24H2 |
|---|---|---|---|
| Rede isolada: o endereço mantido continua respondendo | sim, nos dois sentidos | sim (saída) | sim (saída) |
| Rede isolada: outro endereço deixa de responder | sim, nos dois sentidos | sim (saída) | sim (saída) |
| Isolar sem endereço mantido | recusado; com `-sem-acesso`, nada passa | não rodado | não rodado |
| Conta bloqueada | senha travada e conta expirada | conta desativada | conta desativada |
| Processo suspenso | estado `T` no `/proc` | todas as linhas de execução suspensas | todas as linhas de execução suspensas |
| Recusas (isolar de novo, a própria conta, a própria sessão) | recusadas | recusadas | recusadas |
| Desfazer: rede | os dois endereços voltam; tabela removida | os dois voltam; regras removidas; perfil que estava desligado volta a ficar desligado | idem |
| Desfazer: conta | destravada, com a expiração original; a que já estava travada continua | ativa de novo | ativa de novo |
| Desfazer: processo | volta a rodar | volta a rodar | volta a rodar |
| Pacote depois de tudo | íntegro | íntegro | íntegro |

Não ficou provado: no Windows, tráfego de entrada vindo de outra máquina (a placa da máquina virtual só permite medir a saída), conta de domínio, máquina com política de grupo sobre o Firewall e janela elevada pelo UAC (a conta do laboratório tem o UAC desligado); no Linux, sessão SSH de verdade mantida durante o isolamento (o endereço da sessão é lido de `SSH_CONNECTION`, coberto só por teste com máquina simulada), máquina com firewalld ou ufw ativos e reinicialização com a rede isolada.

## 9. Movimento entre máquinas (mapa do incidente)

O mapa do `pentefino consolidar` é provado nas máquinas de `lab/remoto`, que são contêineres Linux com SSH:

```sh
lab/remoto/subir.sh 5          # sobe alvo-1 a alvo-5
lab/remoto/saltar.sh           # alvo-1 entra no alvo-2 e, de lá, no alvo-3
pentefino remoto -caso MAPA-1 -responsavel "Laboratório" -perfil completo -sudo \
  -alvos lab/remoto/tmp/alvos.txt -chave-ssh lab/remoto/tmp/chave \
  -hosts-conhecidos lab/remoto/tmp/known_hosts -aceitar-chave-nova -saida frota
pentefino consolidar frota
lab/remoto/subir.sh parar
```

Critério: o `frota/consolidado/consolidado.html` mostra as setas alvo-1 → alvo-2 → alvo-3, nessa ordem, com a conta `analista`, os endereços trocados pelos nomes das máquinas e os dois logins na linha do tempo única. O alvo-4 e o alvo-5, sem acesso, ficam fora do desenho. A CI confere o mesmo no `ci.yml`.

No Windows não há cenário automático: são precisas duas máquinas. Para conferir à mão, faça um RDP ou um acesso a compartilhamento de uma para a outra, colete as duas e consolide.

## 10. Leitura da memória RAM (experimental)

O leitor próprio de memória do Linux é provado com uma máquina virtual pequena, montada por `lab/memoria/gerar.sh` (precisa de Docker; usa `/dev/kvm` se houver). A máquina sobe o kernel de uma distribuição, cria dois cenários (`lab/memoria/alvo.c`: memória anônima com escrita e execução, e executável apagado depois de iniciado), grava de dentro dela a lista de processos e os mapas de memória, e tem a memória copiada pelo QEMU:

```sh
BASE=ubuntu:24.04 lab/memoria/gerar.sh /tmp/mem          # ubuntu:22.04 pede DISCO=ide; SEM_KVM=1 dá paginação de 5 níveis
tar -xf /tmp/mem/ref.tar -C /tmp/mem
PENTEFINO_MEMORIA_LAB=/tmp/mem go test ./internal/artefatos/memoria -run ConferirComAMaquina -v
```

A máquina também carrega três módulos do kernel (o `dummy`, da distribuição, e dois compilados de `lab/memoria/modulo`: um comum e um que se tira da lista de módulos, como um rootkit simples) e abre uma porta TCP em escuta, uma conexão estabelecida e uma porta UDP.

Critério: todos os processos da referência aparecem na leitura com o mesmo nome, pai, usuário e executável; as regiões dos processos de teste são iguais às do `/proc/PID/maps`, linha por linha; os módulos da lista são os do `/proc/modules`, com o mesmo endereço e tamanho, e o único fora da lista é o `pentefino_lab_oculto` (que o `/sys/module` da máquina confirma); os soquetes são os de `/proc/PID/fd`, com o mesmo inode, e os de TCP têm endereços, portas e estado iguais aos do `/proc/net/tcp`; a região injetada tem o conteúdo que o programa de teste gravou. Resultado em 15/12/2026:

| Kernel | Processos (memória / referência) | Linhas de mapas conferidas | Módulos (lista / escondido) | Soquetes (todos / TCP) | Diferenças |
|---|---|---|---|---|---|
| 5.15.0-208 (Ubuntu 22.04) | 61 / 60 | 51 | 2 / 1 | 4 / 3 | 0 |
| 6.8.0-155 (Ubuntu 24.04) | 63 / 63 | 51 | 2 / 1 | 4 / 3 | 0 |
| 6.8.0-155, paginação de 5 níveis | 64 / 64 | 51 | 2 / 1 | 4 / 3 | 0 |
| 7.0.0-48 (Ubuntu 26.04) | 70 / 69 | 56 | 2 / 1 | 4 / 3 | 0 |

Análise de ponta a ponta sobre a imagem inteira, com o `yara` de verdade (4.5.0, num contêiner):

```sh
PENTEFINO_MEMORIA_LAB=/tmp/mem PENTEFINO_MEMORIA_COLETA=/tmp/coleta-mem go test ./internal/analysis -run MontarColetaDoLab -v
pentefino analisar -yara regras.yar /tmp/coleta-mem      # regra de teste: o texto PENTEFINO-LAB-MEMORIA-INJETADA
```

Em 15/12/2026, com a imagem do kernel 7.0: "Módulo do kernel escondido: pentefino_lab_oculto" (crítica), "Regra YARA casou na memória: ..., processo alvo (PID 82), região ... rwx (anônima)" (alta) e a região de 8.192 bytes copiada para `memoria_regioes`, com o SHA-256 no CSV. Não ficou provado: máquina de uso real (com contêineres, dezenas de módulos e centenas de soquetes), imagem feita pelo AVML com estas leituras novas, e rootkit que apaga também o registro em `/sys/module`.

O processo a mais na memória, em dois casos, nasceu depois que a máquina listou os processos. Numa máquina real, o caminho é `pentefino coletar -memoria auto` como root e a análise normal; o workflow `memoria.yml` faz isso com o AVML e compara com a lista de processos da coleta.

**Comparação com o Volatility 3 (17/12/2026).** O Volatility só lê memória de Linux com a tabela de símbolos do kernel exato, montada a partir do pacote de depuração do Ubuntu (1 a 2 GB cada, de ddebs.ubuntu.com). As versões da tabela acima não têm esse pacote publicado, então as três imagens foram refeitas com versões que têm (`NUCLEO=`), conferidas de novo com o `/proc` (sem diferença) e comparadas com o Volatility 3 2.28.2 em contêiner:

```sh
NUCLEO=6.8.0-149-generic lab/memoria/gerar.sh ubuntu:24.04 /tmp/mem
lab/memoria/volatility.sh ~/.cache/pentefino-lab/vol3 linux-image-unsigned-6.8.0-149-generic-dbgsym_6.8.0-149.149_amd64.ddeb /tmp/mem/ram.bruta /tmp/vol regras.yar
pentefino analisar -yara regras.yar -saida /tmp/nosso /tmp/coleta-mem   # TestMontarColetaDoLab monta a coleta; com o yara 4.5.0 num contêiner
python3 lab/conferir_volatility.py /tmp/vol /tmp/nosso
```

Critério: `linux.pslist` igual à nossa lista em PID, pai, nome e usuário, e com a mesma hora de início (a nossa é em segundos desde a inicialização e a dele é data e hora: a diferença entre as duas tem de ser a mesma em todos os processos, com folga de 2 ms); `linux.lsmod` igual em nome e tamanho; `linux.hidden_modules` aponta o mesmo módulo escondido; `linux.proc.Maps` com o mesmo número de regiões, e de regiões anônimas com escrita e execução, em cada processo; `linux.sockstat` igual nos soquetes IPv4 e IPv6 (processo, descritor, protocolo, endereços, portas e estado); a região do `linux.malfind` é a que extraímos, com o mesmo começo e o mesmo fim; o `linux.vmayarascan` aponta a mesma regra no mesmo processo, e todas as ocorrências dele caem dentro da região que a nossa análise apontou.

| Kernel | Processos na lista (Volatility / nosso / diferenças) | Hora de início | Módulos na lista | Módulo escondido | Processos com regiões comparadas (regiões) | Soquetes | `malfind` e conteúdo | YARA por processo |
|---|---|---|---|---|---|---|---|---|
| 5.15.0-204 (Ubuntu 22.04) | 61 / 61 / 0 | igual nos 61 | 2 / 2 / 0 | o mesmo | 61 (81), 0 diferentes | 4 / 4 / 0 | igual | mesmo processo, 8.133 ocorrências dentro da região |
| 6.8.0-149 (Ubuntu 24.04) | 63 / 63 / 0 | igual nos 63 | 2 / 2 / 0 | o mesmo | 63 (71), 0 diferentes | 4 / 4 / 0 | igual | mesmo processo, 8.133 ocorrências dentro da região |
| 7.0.0-44 (Ubuntu 26.04) | 70 / 70 / 0 | não comparado | 2 / 2 / 0, com remendo | o mesmo, com remendo | 70 (89), 0 diferentes | 4 / 4 / 0 | igual | mesmo processo, 8.133 ocorrências dentro da região |
| 6.8.0-149, paginação de 5 níveis | só a varredura: 64 / 64 vivos, PID e nome iguais | não comparado | não comparado | não comparado | não comparado | não comparado | não comparado | não comparado |

No kernel 7.0 os plugins de módulos do Volatility 2.28.2 (`linux.lsmod`, `linux.hidden_modules`) terminam com erro ao montar a coluna de marcas do módulo: a `struct taint_flag` desse kernel não tem mais o campo `module`. O `volatility.sh` roda os dois de novo com um remendo de uma linha, só nessa coluna, montado por cima do arquivo no contêiner (o Volatility instalado não muda), e deixa o uso registrado em `<plugin>.remendo`; o conferidor avisa. Com o remendo, a lista e o módulo escondido saem iguais aos nossos. O `linux.malware.check_modules`, sem remendo, voltou vazio nessa imagem. O `linux.psscan` achou de 21 a 47 processos já encerrados (`EXIT_DEAD`) que a nossa leitura não lista, porque ela não varre a memória no Linux; nenhum processo vivo ficou de fora.

Dois limites são do Volatility 2.28.2, não da nossa leitura. No kernel 7.0 o `linux.pslist` não dá a hora de criação dos processos (a coluna vem vazia), e ali a hora de início não tem com o que comparar. E ele não traduz endereços com paginação de 5 níveis: na imagem gerada com `SEM_KVM=1` (a nossa leitura confere com o `/proc` da máquina, 64 processos sem diferença), `linux.pslist`, `linux.lsmod`, `linux.proc.Maps`, `linux.sockstat`, `linux.malfind` e `linux.vmayarascan` voltam vazios e o `linux.hidden_modules` termina com erro de página. Só o `linux.psscan`, que varre a memória física, funciona: achou os mesmos 64 processos vivos, com PID e nome iguais aos nossos (o pai sai 0, porque ele não segue ponteiros nessa imagem). O conferidor reconhece o caso, compara só a varredura e escreve o que ficou sem comparar.

### Windows

A máquina Windows de laboratório é montada por `lab/memoria/windows/gerar.sh` (Docker e `/dev/kvm`): instala sozinha o Windows de avaliação (ISO do centro de avaliação da Microsoft, de 4,7 a 5,2 GB: Server 2022, ou Windows 10 e 11 Enterprise com `SISTEMA=cliente`), sem rede, e no logon roda o `preparar.ps1`, que cria dois processos `ping` (um recebe de outro processo uma região privada de escrita e execução, o outro fica limpo), manda pela serial a lista de processos e os módulos vistos pelo próprio Windows e avisa que a memória pode ser copiada.

```sh
lab/memoria/windows/gerar.sh SERVER_EVAL_x64FRE_en-us.iso /tmp/win-trabalho /tmp/win
# Windows 10 e 11: SISTEMA=cliente (e MEM_MB=4096 no 11), uma pasta de trabalho por sistema
pentefino simbolos -listar /tmp/win/ram.bruta        # mostra a identificação do kernel
# o ntkrnlmp.pdb daquela identificação vai para /tmp/win (o "pentefino simbolos" baixa; ou curl no servidor de símbolos)
PENTEFINO_MEMORIA_LAB_WIN=/tmp/win go test ./internal/artefatos/memoria -run ConferirComAMaquinaWindows -v
```

Critério: todo processo informado pelo Windows está na lista lida da memória com o mesmo nome e pai; executável e linha de comando iguais onde o Windows os informou; os módulos do processo de teste estão entre as regiões, no mesmo endereço; a região injetada aparece no endereço que o `VirtualAllocEx` devolveu; e a varredura não acha processo ativo fora da lista. Resultado em 14/12/2026, Windows Server 2022 (kernel 10.0.20348.587), 2 GB: 45 processos, 0 diferentes; executável igual em 34 de 34 informados; linha de comando igual em 34; 11 de 11 módulos; região injetada no endereço certo; 4 processos já terminados na varredura, nenhum ativo.

| Sistema | Kernel | Memória | Processos na referência | Diferentes | Executável igual | Linha de comando igual | Módulos | Só na varredura (terminados) |
|---|---|---|---|---|---|---|---|---|
| Windows Server 2022 | 10.0.20348.587 | 2 GB | 45 | 0 | 34 de 34 | 34 | 11 de 11 | 4 |
| Windows 10 Enterprise 22H2 | 10.0.19041.2006 | 2 GB | 73 | 0 | 59 de 59 | 59 | 11 de 11 | 5 |
| Windows 11 Enterprise 24H2 | 10.0.26100.1742 | 4 GB | 128 | 0 | 112 de 112 | 112 | 11 de 11 | 2 |

(Números de 14/12. As imagens foram refeitas em 16/12 para a leitura dos módulos do kernel; os números novos estão mais abaixo.)

Nos três a região injetada aparece no endereço certo e nenhum processo ativo fica fora da lista. Na análise, só o processo que recebeu a região sai com gravidade média; antivírus, PowerShell, busca do Windows e SmartScreen saem como baixa. O `pentefino simbolos` baixou sozinho o PDB do Windows 10 no servidor da Microsoft. Com 3,5 GB ou mais, o QEMU põe parte da memória acima dos 4 GB de endereço: a cópia (`vm.py`) vai até o fim, senão a leitura não localiza o kernel.

O processo tirado da lista do kernel não tem cenário na máquina (pediria um driver): é provado nos testes, trocando na imagem os dois ponteiros que um rootkit trocaria (`TestProcessoTiradoDaLista`).

**Módulos do kernel, conteúdo de região e YARA no Windows (16/12/2026).** A imagem é refeita nas máquinas de `lab/vm` com a tarefa `tarefas/memoria.cmd` (guia em lab/vm/LEIAME.md), que cria os cenários, manda pela serial o que o Windows informa e, com `MEMORIA=1`, tem a memória copiada com a máquina parada:

```sh
# pasta de entrada: memoria.ps1 e memoria.cmd com o nome tarefa.cmd (e pentefino.exe, para a coleta de verdade)
DESCARTAR=1 TECLAS=1 MEMORIA=1 MEM_MB=2048 SAIDA_MB=1500 lab/vm/rodar.sh ~/.cache/pentefino-lab/win/limpa10 /tmp/entrada /tmp/win
PENTEFINO_MEMORIA_LAB_WIN=/tmp/win go test ./internal/artefatos/memoria -run 'ConferirComAMaquinaWindows$' -v
```

Critério a mais: todo módulo que o Windows informou (`NtQuerySystemInformation`) está na lista lida da memória com o mesmo caminho, endereço e tamanho; nenhum registro achado só pela varredura está carregado; e o conteúdo lido da região injetada é o que foi gravado (8 KiB, com o texto de marca nas duas páginas).

| Sistema | Processos na referência | Diferentes | Módulos do kernel (lista, referência, iguais) | Registros só na varredura | Desses, carregados |
|---|---|---|---|---|---|
| Windows Server 2022 | 44 | 0 | 123, 123, 123 | 1 | 0 |
| Windows 10 Enterprise 22H2 | 90 | 0 | 153, 153, 153 | 2 | 0 |
| Windows 11 Enterprise 24H2 | 125 | 0 | 162, 162, 162 | 1 | 0 |

Ponta a ponta, no Windows 10 limpo: a tarefa fez uma coleta de verdade (`pentefino.exe coletar`) logo antes da cópia da memória, a imagem entrou nesse pacote (`TestMontarColetaDoLabWindows` com `PENTEFINO_COLETA_DO_LAB`) e a análise rodou com o `yara` 4.5.0 num contêiner:

- os 153 módulos lidos da memória estão todos na relação que o coletor gravou (`sistema/modulos_kernel.csv`): nenhum `modulo_fora_da_listagem`, nenhum `modulo_escondido`;
- a região injetada foi extraída (8.192 bytes, duas páginas lidas) e a regra YARA casou "na memória" apontando o processo que a recebeu e a região; casou também no PowerShell da própria tarefa, que guarda o texto de marca para injetar;
- o único outro achado alto é o PowerShell da tarefa do laboratório (linha de comando com política de execução contornada).

Nessa prova apareceram e foram corrigidos dois defeitos: um processo pego no meio da criação (o atualizador do Edge) saía como processo oculto, e o YARA por processo parava no limite de tamanho antes de chegar ao processo injetado.

**Comparação com o Volatility 3 (16/12/2026).** Nas mesmas três imagens inteiras, com o Volatility 3 2.28.2 em contêiner (`lab/memoria/windows/volatility.sh` baixa e instala; os símbolos ele mesmo busca na Microsoft):

```sh
lab/memoria/windows/volatility.sh ~/.cache/pentefino-lab/vol3 /tmp/win/ram.bruta /tmp/vol regras.yar
pentefino analisar -saida /tmp/nosso <pacote com a mesma imagem>     # TestMontarColetaDoLabWindows monta o pacote
python3 lab/conferir_volatility.py /tmp/vol /tmp/nosso
```

Critério: `windows.pslist` igual à nossa lista em PID, pai, nome, hora de criação e threads; `windows.modules` igual em endereço, tamanho, nome e caminho; `windows.vadinfo` com o mesmo número de regiões, e de regiões privadas com escrita e execução, em cada processo vivo; todo processo apontado pelo `windows.malfind` tem região assim na nossa leitura; o começo da região que extraímos é o que o `malfind` mostra; e o `windows.vadyarascan` acha a regra do laboratório dentro da região extraída.

| Sistema | Processos na lista (Volatility / nosso / diferenças) | Módulos na lista | Processos com regiões comparadas (regiões) | Diferentes | `malfind` sem par | Conteúdo |
|---|---|---|---|---|---|---|
| Windows Server 2022 | 44 / 44 / 0 | 123 / 123 / 0 | 44 (4.816) | 0 | 0 | igual |
| Windows 10 Enterprise 22H2 | 95 / 95 / 0 | 153 / 153 / 0 | 90 (12.237) | 0 | 0 | igual |
| Windows 11 Enterprise 24H2 | 129 / 129 / 0 | 162 / 162 / 0 | 125 (14.406) | 0 | 0 | igual |

Nas varreduras, que não precisam bater: o `psscan` não achou nenhum processo que a nossa varredura não tenha; a nossa achou a mais quatro processos já terminados no Windows 10, um no 11, e o System no 11. O `modscan` trouxe de um a oito registros sem nome e com endereço impossível (lixo) e não achou o registro de módulo descarregado que a nossa acha (`WdBoot.sys` ou `EhStorClass.sys`, sempre "carregado: não"). O `vadyarascan` achou a regra no processo injetado, dentro da região extraída, e no PowerShell da tarefa, que guarda o texto para injetar.

O driver tirado da lista também não tem cenário na máquina (pediria carregar driver sem assinatura): é provado trocando na imagem os dois ponteiros (`TestModuloTiradoDaLista`, `TestMemoriaWindowsModuloEscondido`).

## 11. Contêineres e Kubernetes

Os cenários de contêiner ficam em `lab/conteineres`, fora do `simular.sh`, porque pedem um Docker e um cluster descartáveis. Nada é exposto para fora da máquina: o Docker isolado roda sem rede e o servidor da API do cluster escuta só em `127.0.0.1`. As imagens (`docker:29-dind`, `kindest/node:v1.37.0`, `nginx:1.29-alpine`, `alpine:3.22`) têm de estar no Docker local, e o `kind` (v0.33.0) é um binário à parte.

```sh
CGO_ENABLED=0 go build -o /tmp/pentefino ./cmd/pentefino

# Docker isolado: coleta limpa, cenários D1 a D5, coleta de novo
lab/conteineres/docker.sh /tmp/pentefino /tmp/dk
python3 lab/conteineres/conferir.py /tmp/dk/limpo /tmp/dk/ataque docker

# Cluster de um nó, com o log de auditoria ligado
lab/conteineres/k8s/criar.sh ~/kind
lab/conteineres/k8s/coletar.sh /tmp/pentefino LAB-K8S-LIMPO /tmp/k8s/limpo
lab/conteineres/k8s/simular.sh
lab/conteineres/k8s/coletar.sh /tmp/pentefino LAB-K8S-ATAQUE /tmp/k8s/ataque
python3 lab/conteineres/conferir.py /tmp/k8s/limpo /tmp/k8s/ataque k8s
lab/conteineres/k8s/apagar.sh ~/kind
```

A coleta roda de verdade, como root, dentro do Docker isolado e dentro do nó. `PERFIL=conteineres` na frente do `docker.sh` ou do `coletar.sh` troca o perfil `completo` pelo `conteineres`. O conferidor reprova se a máquina limpa tiver achado alto ou crítico, ou se um cenário não virar o achado esperado com a gravidade esperada.

| Cenário | Técnica | O que faz | Achado |
|---|---|---|---|
| D1 | T1611 | Contêiner privilegiado, com `--pid host` e `/` montada | `lnx.conteiner.raiz_montada` (alta) |
| D2 | T1611 | De dentro do D1, `nsenter -t 1 -m` deixa um processo no espaço de montagem da máquina | `lnx.conteiner.fuga` (crítica) |
| D3 | T1105 | Cópia do busybox em `/tmp/.cache/kworker` num contêiner nginx comum | `lnx.conteiner.binario_novo` (alta) |
| D4 | T1610 | Contêiner com o soquete do Docker montado | `lnx.conteiner.soquete` (baixa) |
| D5 | T1611 | Contêiner com a capacidade `SYS_ADMIN` | `lnx.conteiner.capacidade_perigosa` (média) |
| K1 | T1610 | Pod privilegiado, com `hostPID` e a raiz do nó em `hostPath` | `lnx.conteiner.raiz_montada` e `lnx.k8s.pod_perigoso_criado` (altas) |
| K2 | T1611 | De dentro do K1, `nsenter -t 1 -m` | `lnx.conteiner.fuga` (crítica) |
| K3 | T1105 | Programa novo em pasta oculta do pod `loja/site` | `lnx.conteiner.binario_novo` (alta) |
| K4 | T1543 | Manifesto plantado em `/etc/kubernetes/manifests` | `lnx.k8s.pod_estatico` (alta) |
| K5 | T1609 | `kubectl exec` num pod | `lnx.k8s.exec_em_pod` (média) |
| K6 | T1098 | Vínculo de `cluster-admin` para uma conta de serviço | `lnx.k8s.admin_concedido` (alta) |
| K7 | T1552.007 | Segredos de todos os espaços listados com o token dessa conta | `lnx.k8s.segredos_lidos` (média) |
| K8 | T1609 | Configuração do kubelet com acesso anônimo e `AlwaysAllow` (só o arquivo; o kubelet não é reiniciado) | `lnx.k8s.kubelet_aberto` (alta) |

Em 16/12/2026, com o perfil `completo` e com o perfil `conteineres`: no Docker isolado, máquina limpa sem achado e os cinco cenários aprovados; no cluster, máquina limpa com dois achados baixos (o `kube-proxy` privilegiado e o `etcd` com pasta da máquina, que existem em todo cluster) e os oito cenários aprovados, com o cluster criado do zero pelos roteiros.

O que esta prova não cobre: Podman, CRI-O, k3s, rke2 e cgroup v1 (os caminhos estão previstos, sem laboratório); cluster de vários nós e cluster gerenciado, onde o log de auditoria não fica no nó; acesso anônimo aceito pelo servidor da API e pedidos negados em série, que só têm teste de unidade. Na imagem `docker:dind` o cliente `docker` fica em `/usr/local/bin`, fora das pastas de onde o coletor aceita chamar programas, e o roteiro cria um atalho em `/usr/bin`; numa instalação comum ele já está lá. Os dados de teste de `internal/analysis/testdata/k8s` saíram da coleta do cenário no cluster.

## 12. Pacotes de instalação

Os pacotes da release (`cmd/pacotes`, chamado pelo `build.sh`) são conferidos com as ferramentas de verdade, em contêineres sem rede:

```sh
SAIDA=/tmp/dist ./build.sh v1.0.0
lab/pacotes/conferir.sh /tmp/dist v1.0.0
```

O roteiro confere o `SHA256SUMS`, instala, executa e remove o `.deb` num Ubuntu 24.04 e o `.rpm` num Rocky Linux 9 (com `rpm -K` nos dois `.rpm` e `rpm -V` depois de instalar), compara o binário instalado com o da release e carrega e executa a imagem da central. Em 16/12/2026: aprovado, e dois builds em pastas diferentes deram `SHA256SUMS` idênticos.

Não coberto: os pacotes arm64 só têm a estrutura conferida (não foram instalados numa máquina arm64); os manifestos do winget, do Scoop e do Homebrew não passaram pelas ferramentas de verdade (a fórmula passa no `ruby -c`, o JSON e os YAML são lidos nos testes).

## 13. Comparativo com outras ferramentas

O Pente-fino, o UAC, o Velociraptor e o CyLR rodam nos mesmos cenários, uma ferramenta por máquina nova e sem rede, três vezes cada. O passo a passo, as versões e as somas dos arquivos baixados estão em [comparativo/LEIAME.md](comparativo/LEIAME.md); o resultado comentado, em [docs/COMPARATIVO.md](../docs/COMPARATIVO.md).

```sh
lab/comparativo/linux.sh ferramentas saida/linux
python3 lab/comparativo/conferir.py linux saida/linux --markdown
lab/comparativo/windows.sh ~/.cache/pentefino-lab/win/limpa10 ferramentas-win saida/windows
python3 lab/comparativo/conferir.py windows saida/windows --markdown
```

Em 16/12/2026: no contêiner Ubuntu 24.04 (11 cenários), Pente-fino completo 11, UAC `full` 10, UAC `ir_triage` e Pente-fino rápido 9, Velociraptor e CyLR 4. Na máquina virtual com Windows 10 (16 cenários), Pente-fino completo (com e sem `-direto-no-zip`) e Velociraptor 15, CyLR 14, Pente-fino rápido 13. A bateria do Windows leva cerca de uma hora e a pasta de saída passa de 2 GB.

Não coberto: KAPE, Windows 11, Linux com systemd, Docker e auditd (L2, L11 e L12), e o Velociraptor com servidor ou coletor offline montado. Ao mudar o `simular` ou um marcador de cenário, confira o `conferir.py` do comparativo: ele tem a própria lista de marcadores.
