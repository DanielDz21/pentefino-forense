# Análise automática: como funciona

`pentefino analisar` (e o próprio `coletar`, ao final) lê uma coleta e gera, numa pasta `<coleta>_analise/` **fora** do pacote de evidência:

| Arquivo | Conteúdo |
|---|---|
| `relatorio.html` | Relatório autossuficiente (abre offline): conclusão, achados (com busca e filtros por severidade, técnica, categoria e origem da regra), o que mudou desde a linha de base, linha do tempo inteira (até 250 mil eventos, com período, busca e filtro por fonte) e dados da coleta. Sem JavaScript os achados e as tabelas continuam legíveis; a linha do tempo, não (use o `linha_do_tempo.csv`) |
| (dentro do `relatorio.html`, do PDF e do `achados.json`) | **História do incidente**: os achados de severidade média ou maior em ordem de data, com a etapa do ataque de cada um, as lacunas da narrativa e as providências ("o que fazer agora", "o que não fazer"). Só aparece quando há achado desse nível que não existia na linha de base |
| `relatorio_tecnico.pdf` | Relatório técnico pelas fases do NIST SP 800-86 (coleta, exame, análise e relato), para anexar a laudo, chamado ou registro do incidente: identificação, integridade e assinatura do pacote, achados de severidade média ou maior com evidência, cronologia dos destaques, alcance e limites, espaço para assinatura e o SHA-256 de cada artefato em anexo |
| `achados.json` | Os mesmos achados em formato estruturado, para integrar a SIEM ou planilhas |
| `linha_do_tempo.csv` | Todos os eventos com horário em UTC (abre no Excel ou no Timeline Explorer) |
| `execucoes.csv` | Vestígios de execução do Windows: Prefetch, Amcache, Shimcache, BAM e UserAssist (com o significado de cada horário) |
| `arquivos_recentes.csv` | Arquivos e pastas abertos pelos usuários do Windows (atalhos da pasta Recent e Jump Lists) |
| `memoria_modulos.csv`, `memoria_soquetes.csv`, `memoria_regioes.csv`, `memoria_regioes/` | Da imagem de memória do Linux (experimental): módulos do kernel pelos dois caminhos de leitura, soquetes de cada processo e o conteúdo das regiões injetadas, com SHA-256 (seção "Memória RAM do Linux") |
| `memoria_processos.csv` | Processos lidos da imagem de memória (experimental). No Linux: PID, pai, usuário, nome, executável, se foi apagado, linha de comando, número de regiões, regiões anônimas com escrita e execução e se o processo está fora da lista que a coleta fez por /proc. No Windows: PID, pai, nome, criação, saída, threads, executável, linha de comando, regiões, regiões privadas com escrita e execução, se está na lista do kernel e se está fora da listagem da coleta |
| `acessos.csv` | Logons vindos de outros endereços (e, no Windows, uso de credenciais para chegar a outra máquina): horário, sentido, outra ponta, conta, protocolo, sucesso ou falha e fonte. É o que o `consolidar` cruza para montar o mapa do incidente |
| `uso_de_rede.csv` | Amostras do SRUM: quanto cada programa enviou e recebeu pela rede, por usuário, de hora em hora |
| `usn.csv` | Criações, exclusões e renomeações de programas, scripts e arquivos compactados no diário USN do NTFS |
| `navegacao.csv` | Visitas e downloads de Chrome, Edge, Brave e Firefox (perfil completo) |
| `sessoes.csv` | Linux: logins, logouts, inicializações (wtmp) e logins com falha (btmp) |
| `auditd_execucoes.csv` | Linux: programas executados segundo o auditd, com conta efetiva e conta do login original (auid) |
| `mudancas_linha_de_base.csv` | Itens novos e removidos em relação à linha de base (quando `-base` é usado) |
| `comunicado_anpd_rascunho.md` / `.html` | Rascunho da comunicação de incidente à ANPD |

```bash
pentefino analisar [-base BASE.zip] [-ioc iocs.txt] [-yara regras.yar] [-sigma pasta] [-sem-sigma] [-saida pasta] COLETA.zip
```

## Leitores próprios

A análise não depende do Windows nem de ferramentas externas: os artefatos binários são lidos por código da própria ferramenta, e por isso uma coleta do Windows pode ser analisada num Linux.

| Artefato | O que se extrai | Conferido com |
|---|---|---|
| Logs `.evtx` | Todos os eventos, inclusive de logs "sujos" (blocos além do cabeçalho) | python-evtx e EvtxECmd |
| Prefetch `.pf` (XP ao 11, inclusive comprimido) | Executável, até 8 últimas execuções, total de execuções, volumes, arquivos carregados | PECmd |
| `SYSTEM` | Shimcache (com a marca de execução do Windows 10/11), BAM, serviços, USB, BootExecute e LSA | AppCompatCacheParser |
| `Amcache.hve` | Arquivos executáveis com SHA-1, editor, versão e primeiro registro | AmcacheParser |
| `NTUSER.DAT` | UserAssist (programas abertos pelo Explorer) e chaves Run do usuário | |
| `SOFTWARE` (perfil completo) | Run, Winlogon, IFEO, SilentProcessExit, AppInit_DLLs | |
| `$UsnJrnl:$J` e `$MFT` (perfil completo) | Criação, exclusão e renomeação de cada arquivo, com o caminho completo resolvido pela árvore da `$MFT` | MFTECmd |
| Atalhos `.lnk` | Destino, datas e tamanho do destino, tipo e série da unidade, máquina e endereço MAC de origem | LECmd |
| Jump Lists | Arquivos recentes e fixados por aplicativo, com contagem de aberturas e último acesso | JLECmd |
| `History` e `places.sqlite` (perfil completo) | Visitas e downloads de Chrome, Edge, Brave e Firefox; o `-wal` é aplicado, como o SQLite faria | SQLite (módulo `sqlite3` do Python, nos testes) |
| `wtmp`, `btmp`, `utmp` (Linux) | Logins, logouts, inicializações e falhas de login, com terminal e endereço de origem | `utmpdump` |
| `audit.log` (Linux) | Eventos agrupados pelo serial; linha de comando do `EXECVE` (argumentos em hexadecimal e partidos), autenticações e mudanças de conta | `ausearch` (no laboratório) |
| `docker inspect`, `podman inspect` e `crictl inspect` (Linux) | Imagem, comando, estado, montagens e privilégios de cada contêiner; no Kubernetes, também o pod e o espaço de nomes | saída do próprio runtime, no laboratório |
| `conteineres/camadas.jsonl` e `processos/isolamento.csv` (Linux) | O que mudou em cada contêiner depois da imagem; grupo de controle e espaços de nomes de cada processo | `docker diff` e `/proc` da própria máquina, no laboratório |
| Manifestos de pods estáticos, configuração do kubelet e log de auditoria do servidor da API (Linux) | Pods que o kubelet executa sem passar pela API; autenticação do kubelet; quem criou pod, executou comando em pod, concedeu papel ou leu segredos | cluster de laboratório (`kind`) |

Hives lidos com o sistema ligado costumam estar "sujos" (com alterações ainda nos arquivos `.LOG1` e `.LOG2`). A ferramenta aplica esses logs antes de ler, como o Windows faria; sem isso, entradas recentes se perdem. As conferências com as ferramentas de Eric Zimmerman rodam a cada alteração no workflow [`conferencia.yml`](../.github/workflows/conferencia.yml), e o comando `pentefino interpretar <arquivo>` expõe esses leitores para uso avulso (saída em JSON, um objeto por linha).

## Regras Sigma

Os logs de eventos da coleta são avaliados por 2.080 regras do [SigmaHQ](https://github.com/SigmaHQ/sigma) embutidas no executável (status `stable` ou `test`, nível médio ou mais grave). Cada regra que dispara vira um achado com o nível da regra, as técnicas ATT&CK, até 10 eventos de exemplo, os falsos positivos conhecidos e a identificação exigida pela [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License): autor e caminho da regra. As descrições das regras são as originais, em inglês.

As regras por categoria (`process_creation`, `network_connection` etc.) são avaliadas sobre os eventos do Sysmon e, no caso de criação de processos, também sobre o evento 4688 do Security, com os campos traduzidos. Para usar regras próprias, ponha os `.yml` numa pasta e passe `-sigma pasta`; regras que usam recursos não suportados (agregações como `count`) aparecem nos avisos do relatório com o motivo.

## Nota de risco

Cada máquina recebe uma nota de 0 a 100 para priorizar a investigação: crítico vale 35 pontos, alto 12, médio 4 e baixo 1; cada categoria de ataque distinta além da primeira soma 5 (até 20); a nota nunca fica abaixo de 70 com um achado crítico, 40 com um alto e 15 com um médio. A conta aparece no relatório. Faixas: baixo (0 a 14), moderado (15 a 39), alto (40 a 69) e crítico (70 a 100). Não é uma probabilidade de comprometimento.

## Achados

Cada achado tem severidade (crítica, alta, média, baixa ou info), técnica do MITRE ATT&CK, explicação em linguagem simples, recomendação e as evidências exatas (arquivo da coleta e trecho). As regras cobrem, entre outros:

**Windows**: linhas de comando maliciosas (PowerShell codificado, inclusive o de um PowerShell que já fechou, pela linha de comando que o evento 400 do log clássico guarda, com o comando decodificado na evidência; download por script, LOLBins como mshta, regsvr32, rundll32 e certutil, Mimikatz, dump do LSASS, apagamento de cópias de sombra); processos em pastas de usuário ou temporárias; documento do Office abrindo interpretador; programas suspeitos com conexão externa ou porta de escuta; chaves Run, Winlogon e BootExecute; serviços e tarefas com binários fora do sistema; assinaturas WMI; exclusões e desativação do Defender; executáveis em pastas temporárias; eventos de log apagado (1102), contas criadas (4720), inclusão em grupos (4732), serviços instalados (7045), força bruta (4625) e scripts PowerShell suspeitos (4104); as regras Sigma; programa criado, executado e apagado (diário USN); programa ou script com datas possivelmente adulteradas (`$MFT`); cifragem em massa e nota de resgate (diário USN); programa em pasta temporária, ferramenta de transferência ou envio volumoso pela rede (SRUM); ferramentas de ataque e programas executados de pastas suspeitas (Prefetch, BAM, UserAssist, Amcache, Shimcache); IFEO, SilentProcessExit, AppInit_DLLs, pacotes LSA não padrão e ServiceDll fora do sistema.

Regras da própria equipe, em YAML, entram com `-regras` ([REGRAS.md](REGRAS.md)).

Duas coisas que a análise do Windows deixa de fora de propósito, para a máquina sem incidente não gerar alerta:

- **O que a própria coleta abriu.** O coletor e os processos que descendem dele (o PowerShell com comando codificado que ele usa para listar processos, por exemplo) não viram achado de processo. O coletor é reconhecido pelo hash do executável gravado no manifesto.
- **O que o instalador do Windows fez.** A coleta grava a data de instalação do sistema (`sistema/instalacao.txt`). Conta criada, inclusão em grupo e serviço instalado até uma hora antes ou depois dessa data saem como informativos, com a explicação: são as contas, os grupos e os serviços de fábrica. Serviço em pasta suspeita ou com comando suspeito nunca é rebaixado, e coleta antiga, sem o arquivo, não rebaixa nada.

Em pacote de Windows, a análise procura os arquivos sem distinguir maiúsculas de minúsculas: a pasta do sistema vem como `C:\Windows` numa máquina e `C:\WINDOWS` em outra (Windows 11).

**Linux**: processos com executável apagado ou rodando da memória (memfd); processos em /tmp e /dev/shm; disfarce de thread do kernel; shell reverso; ld.so.preload; contas com UID 0; cron, systemd e arquivos de shell com comandos maliciosos; cron que executa arquivo de pasta temporária e **script chamado pelo cron com comando malicioso** (a linha do agendamento pode ser inocente: a análise lê o conteúdo do script, que a coleta guarda em `persistencia/cron_alvos.jsonl`); comandos suspeitos nos históricos; SUID fora do sistema; força bruta de SSH e **força bruta seguida de login bem-sucedido**; comandos suspeitos registrados pelo auditd; contêiner com a raiz da máquina montada, em modo privilegiado, com capacidade perigosa do kernel ou com o soquete do runtime; programa que não veio da imagem; processo de contêiner fora do isolamento; e, no nó de Kubernetes, pod estático estranho, kubelet aberto e o que o log de auditoria registra (seção "Contêineres e Kubernetes").

**Navegadores** (os dois sistemas): programa, script ou imagem de disco baixado; download que o navegador marcou como perigoso; programa baixado e depois executado.

**Servidor web** (os dois sistemas): scripts (PHP, ASP.NET, JSP e semelhantes) criados ou alterados na pasta do site nos 7 dias anteriores à coleta.

**Comuns**: indicadores de comprometimento (hashes MD5, SHA-1 ou SHA-256, IPs e domínios) e regras YARA.

## Contêineres e Kubernetes (Linux)

A coleta feita no servidor de contêineres ou no nó do cluster traz quatro coisas que a análise cruza:

- **Inventário do runtime:** `docker inspect`, `podman inspect` e `crictl inspect` (containerd ou CRI-O). O `crictl` é procurado por caminho fixo (`/usr/bin`, `/usr/local/bin`, pasta do rke2, `k3s crictl`), nunca pelo `PATH` da máquina.
- **Camada gravável** (`conteineres/camadas.jsonl`): o coletor acha as montagens overlay em `/proc/self/mountinfo` e lista o que existe na camada de cima de cada uma, isto é, o que foi criado, alterado ou apagado depois da imagem. Vale para qualquer runtime e não depende de `docker diff`.
- **Isolamento dos processos** (`processos/isolamento.csv`): grupo de controle e espaços de nomes de cada processo.
- **Nó de Kubernetes:** manifestos de pods estáticos, configuração do kubelet e, quando está ligado e fica neste nó, o log de auditoria do servidor da API. Chaves, certificados e arquivos de credencial (`admin.conf`, `pki/`) nunca são copiados.

| Regra | Gravidade | O que acusa |
|---|---|---|
| `lnx.conteiner.fuga` | crítica | Processo cujo grupo de controle é de um contêiner, mas que roda no espaço de montagem da máquina (o do PID 1): é o que sobra de um `nsenter` ou de uma fuga. Não dispara quando a coleta é feita de dentro de um contêiner |
| `lnx.conteiner.raiz_montada` | alta | Contêiner com `/` da máquina montada |
| `lnx.conteiner.binario_novo` | média; alta em pasta temporária ou oculta | Executável (ELF ou script com permissão de execução) que está na camada gravável, ou seja, não veio da imagem. O arquivo entra no pacote de amostras |
| `lnx.conteiner.privilegiado` | média | Contêiner em modo privilegiado |
| `lnx.conteiner.caminho_sensivel` | média | Pasta sensível da máquina montada (`/etc`, `/root`, `/var/lib/kubelet`, `/proc` e outras) |
| `lnx.conteiner.capacidade_perigosa` | média | Capacidade do kernel que permite sair do isolamento (`SYS_ADMIN`, `SYS_MODULE`, `SYS_PTRACE` e outras) |
| `lnx.conteiner.processos_da_maquina`, `lnx.conteiner.soquete` | baixa | Contêiner que enxerga os processos da máquina; contêiner com o soquete do runtime |
| `lnx.k8s.pod_estatico` | média; alta se pede acesso à máquina | Manifesto na pasta de pods estáticos que não é componente do plano de controle |
| `lnx.k8s.kubelet_aberto` | alta, média ou baixa | Kubelet com acesso anônimo e `AlwaysAllow` (alta), só um dos dois (média) ou só a porta de leitura ligada (baixa) |
| `lnx.k8s.pod_perigoso_criado` | alta | Criação, registrada na auditoria, de pod privilegiado, com `hostPID`, capacidade perigosa ou pasta sensível da máquina |
| `lnx.k8s.admin_concedido` | alta | Vínculo que dá `cluster-admin` a alguém, ou qualquer papel a usuário não autenticado |
| `lnx.k8s.acesso_anonimo` | alta | Pedido de usuário anônimo aceito sobre um recurso do cluster |
| `lnx.k8s.exec_em_pod` | média | `kubectl exec` ou `attach` em pod, com o comando, o usuário e o endereço de origem; também vai para a linha do tempo |
| `lnx.k8s.segredos_lidos` | média | Segredos listados, ou dez ou mais lidos, por quem não é componente do cluster |
| `lnx.k8s.negado_em_serie` | média | Vinte ou mais pedidos negados ao mesmo usuário |

Cada contêiner recebe um achado de configuração só, o mais grave. Contêineres do espaço `kube-system` ficam em baixa nas regras de configuração: o `kube-proxy` é privilegiado e o `etcd` monta pasta da máquina em qualquer cluster. As regras da auditoria ignoram o que os componentes do próprio cluster fazem (contas `system:node:`, `system:kube-` e as contas de serviço do `kube-system`) e a instalação pelo `kubeadm`.

Limites:

- As regras `lnx.k8s.*` da auditoria só existem se o log de auditoria estiver ligado no servidor da API e ficar no nó coletado. Em cluster gerenciado (EKS, GKE, AKS) esse log fica no provedor, não no nó. Quando ele não vem, o relatório diz que essas perguntas ficaram sem exame.
- O corpo do pedido (o manifesto do pod criado, o vínculo de papel) só está no log se a política de auditoria gravar no nível `Request` para esses recursos; em `Metadata`, as regras de pod perigoso e de papel concedido não têm o que ler. A política usada no laboratório está em `lab/conteineres/k8s/auditoria.yaml`.
- A camada gravável só é lida de contêiner em execução, com armazenamento overlay. Arquivo maior que 64 MiB entra sem hash.
- Coleta de dentro de um contêiner não vê os grupos de controle da máquina: a regra de fuga não se aplica.
- O estado do cluster (objetos no etcd, papéis, pods de outros nós) não é consultado: a coleta não fala com o servidor da API.
- Provado com Docker 29, containerd e Kubernetes 1.37 (`kind`). Podman, CRI-O, k3s e rke2 têm os caminhos previstos, mas não foram exercitados em laboratório.

## Linha de base

Com `-base`, a análise compara 24 categorias entre a máquina saudável e a atual: contas, administradores, grupos privilegiados, chaves Run, serviços, tarefas, WMI, exclusões do Defender, pasta Inicializar, chaves SSH, cron, unidades systemd, SUID, ld.so.preload, portas em escuta, executáveis de processos, programas e pacotes instalados, módulos do kernel, arquivo hosts e executáveis em pastas temporárias. Itens novos de categorias sensíveis viram achados. Achados que **já existiam** na linha de base perdem prioridade, o que reduz o ruído de software legítimo incomum.

## IOCs

Um indicador por linha, com descrição opcional após `#`. Aceita a notação "desarmada" usada em relatórios de inteligência:

```text
# Campanha X, relatório do CERT.br
44d88612fea8a8f36de82e1278abb02f      # amostra (EICAR, arquivo de teste)
203.0.113[.]4                           # servidor C2
hxxp://atualizacao-segura[.]example/x   # URL de download
```

## YARA

`-yara regras.yar` executa o `yara` instalado na estação do analista sobre os arquivos copiados na coleta (incluindo a memória, se houver). Quando a imagem de memória (Linux ou Windows) pôde ser lida, o `yara` examina também as regiões de cada processo, e o achado `yara.memoria` diz em qual processo a regra casou. Até 4 GiB de regiões são examinados (páginas vazias do fim de cada região não contam); passando disso, ou se as regiões não puderem ser lidas, o relatório avisa. O binário não é embutido para manter o triagem sem dependências.

## Limites

A análise é heurística e serve à **triagem**: priorizar o que olhar primeiro. Ela pode ter falsos positivos (software legítimo com comportamento incomum) e falsos negativos (técnicas que não têm regra). As conclusões finais exigem a revisão de um analista.

## Quanto saiu pela rede (SRUM)

O Windows mantém um monitor de uso de recursos (SRUM) que anota, mais ou menos de hora em hora, quantos bytes cada programa enviou e recebeu pela rede, por usuário, e guarda isso por 30 a 60 dias no arquivo `SRUDB.dat`. É a fonte da própria máquina que responde, depois do fato, "quanto saiu e por qual programa". O arquivo fica bloqueado pelo sistema; a coleta o copia por uma cópia de sombra temporária, no perfil `completo`.

A análise lê o banco com um leitor próprio do formato ESE e entrega:

- a seção "Uso de rede por programa" do relatório, com os 15 programas que mais enviaram, o total do período e a maior amostra de cada um;
- `uso_de_rede.csv`, com todas as amostras;
- na linha do tempo, cada amostra em que um programa enviou 100 MB ou mais.

Três regras olham esses números (só programas; serviços e pacotes da loja ficam de fora):

| Regra | Severidade | Quando dispara |
|---|---|---|
| `win.srum.ferramenta_de_transferencia` | alta | Programa feito para copiar dados para fora (rclone, MEGA, WinSCP, restic, ngrok e semelhantes) enviou 20 MB ou mais no período. `curl`, `ftp`, `bitsadmin` e `certutil` na pasta do sistema não contam só pelo nome |
| `win.srum.envio_de_pasta_suspeita` | alta | Programa que roda de pasta temporária, pública, de downloads ou da lixeira enviou 100 MB ou mais no período |
| `win.srum.envio_volumoso` | média | Qualquer programa enviou 2 GB ou mais numa única amostra, e pelo menos 3 vezes o que recebeu nela |

O que os números não dizem:

- para onde os dados foram nem quais eram: cruze o horário com os logs do firewall ou do proxy;
- o horário exato: cada amostra soma cerca de uma hora e leva o horário em que foi gravada;
- o tráfego da máquina para ela mesma não entra;
- a última hora antes da coleta pode faltar: o leitor não aplica os logs de transação do banco, e o relatório avisa quando o banco foi copiado sem estar fechado;
- backup, sincronização de arquivos e videoconferência enviam muito todos os dias. A regra de envio volumoso é de severidade média por isso; use as exceções da equipe para o que for rotina conhecida.

No rascunho da ANPD, o volume somado dos programas apontados aparece como teto do que pode ter saído por eles neste equipamento.

`pentefino interpretar SRUDB.dat` escreve as amostras de rede e de uso de disco por programa; `-tipo ese` despeja qualquer banco ESE, tabela por tabela.


Quando o diário USN da coleta mostra o desenho de uma cifragem em massa, a análise mede o tamanho dela e mostra na seção "Alcance da cifragem" do relatório, no PDF e no rascunho da ANPD:

- a extensão nova dos arquivos, quantos foram atingidos e em quantas pastas;
- o início e o fim (o início é o ponto de partida para achar, na linha do tempo, o programa que rodou pouco antes);
- as pastas e os tipos de arquivo mais atingidos e os perfis de usuário;
- a possível nota de resgate: o mesmo arquivo de texto criado em muitas pastas.

O achado `win.ransomware.cifragem_em_massa` (ATT&CK T1486, severidade crítica) só sai quando tudo isto vale junto: pelo menos 100 arquivos ganharam a mesma extensão, 100 deles dentro de uma hora, em 3 pastas ou mais, vindos de 3 tipos diferentes, com pelo menos 20 arquivos de dados de usuário (documentos, planilhas, imagens, bancos), e a extensão não é uma das comuns (`.bak`, `.tmp`, `.zip` e semelhantes). Valem as renomeações e também o caso em que o programa grava a cópia cifrada e apaga o original. A nota entra no mesmo achado e é apontada como arquivo suspeito, o que a leva para o pacote de amostras. Sem cifragem medida, o mesmo arquivo de texto criado em 20 pastas ou mais em uma hora vira o achado `win.ransomware.nota_em_varias_pastas`, de severidade alta.

O que a medida não diz:

- o número é um piso: conta só o que o diário ainda guarda (ele é circular) e, no máximo, o último milhão de mudanças. Se o diário começa a menos de uma hora do início medido, o relatório escreve "ou antes";
- cifragem que regrava o arquivo sem mudar o nome não aparece;
- compartilhamentos de rede e outras máquinas ficam de fora: colete as outras máquinas e use o `consolidar`;
- cifragem não prova que os dados foram copiados para fora.

A linha "Recuperação" diz se a análise encontrou comando de apagamento das cópias de sombra. Ela não verifica se as cópias ainda existem.


Cada arquivo do NTFS tem dois jogos de datas na `$MFT`. O do atributo `$STANDARD_INFORMATION` é o que o Explorer e o `dir` mostram, e qualquer programa pode trocá-lo. O do atributo `$FILE_NAME` é gravado pelo próprio Windows ao criar, renomear ou mover o arquivo, e os programas comuns não o alcançam. Quem quer que um programa recém-chegado pareça antigo troca o primeiro; o segundo fica com a data verdadeira.

A regra `win.evasao.datas_adulteradas` (ATT&CK T1070.006) olha só programas e scripts em uso e exige os dois sinais juntos:

1. a criação mostrada é mais de um minuto anterior à criação gravada no nome;
2. a criação mostrada cai num segundo exato, sem fração, e a do nome tem fração. O relógio do NTFS conta de 100 em 100 nanossegundos, então data redonda costuma ter sido escrita por uma ferramenta.

Ficam de fora as pastas em que instaladores gravam arquivos com a data do pacote (`Program Files`, `WinSxS`, `Package Cache`, `AppData\Local\Programs` e semelhantes). O relatório mostra no máximo os 20 arquivos criados mais recentemente e avisa se havia mais.

A severidade é média e o texto fala em "possivelmente": cópias que preservam datas (`robocopy /COPY:T`, extração de alguns compactadores) produzem o mesmo desenho. O achado entra na linha do tempo e na história do incidente pela data do `$FILE_NAME`, que é a que vale. Ele precisa da `$MFT`, que vem nos perfis `completo` e `ransomware`.

Limite conhecido: uma ferramenta que move o arquivo depois de trocar as datas, ou que grava direto no disco, também troca o `$FILE_NAME`; esse caso a regra não vê.

Para ver as datas de qualquer arquivo, `pentefino interpretar -tipo mft ntfs/MFT` escreve uma linha por registro, com `criacao_utc` (mostrada) e `criacao_nome_utc` (gravada pelo sistema).

## Acessos entre máquinas

A análise junta numa tabela só (`acessos.csv`) os logons que a máquina registrou vindos de outro endereço:

| Sistema | Fonte | O que entra |
|---|---|---|
| Windows | `logs/eventos_chave.csv`, eventos 4624 e 4625 | Logon de rede (tipo 3), RDP (tipo 10) e rede com senha em texto claro (tipo 8), com sucesso ou falha. Contas de máquina (`NOME$`), `ANONYMOUS LOGON` e origem local ficam de fora |
| Windows | evento 4648 | Uso de credenciais explícitas para chegar a outro servidor: é a única fonte que mostra a **saída** desta máquina |
| Windows | sessões de terminal 21 e 25 | Logon e reconexão por RDP, com o endereço de origem |
| Linux | `auth.log`, `secure` e journal | `Accepted` e `Failed` do sshd, com conta, endereço e método |
| Linux | wtmp e btmp | Sessões e falhas que trazem endereço de origem |

O mesmo logon visto em duas fontes (4624 e sessão de terminal, `auth.log` e journal) conta uma vez: mesma origem, conta e resultado em até 5 segundos.

Sozinha, a tabela não gera achado. Ela serve ao `pentefino consolidar`, que cruza os acessos de todas as coletas e monta o mapa do incidente (docs/REMOTO.md).

Limites conhecidos:

- o evento 1149 (autenticação do RDP, log RemoteConnectionManager) ainda não é coletado no CSV de eventos-chave; o RDP entra pelo 4624 tipo 10 e pelas sessões 21 e 25;
- o `auth.log` no formato antigo não tem ano nem fuso: a análise usa o ano da coleta e trata a hora como UTC. Arquivos rotacionados e compactados (`.gz`) do `auth.log` não são lidos; o wtmp rotacionado é;
- o CSV de eventos-chave guarda 30 dias e até 20 mil eventos por log: num servidor movimentado, os logons mais antigos não estão lá;
- login do sshd sem terminal (um comando só, `scp`) não vai para o wtmp: só aparece se o `auth.log` ou o journal foi coletado.

## Memória RAM do Linux (experimental)

Quando a coleta foi feita com `-memoria` num Linux, a análise lê a imagem da RAM (`memoria/ram.lime`, o formato do AVML) sem depender de pacote de símbolos. A coleta guarda, logo depois da captura, dois arquivos da própria máquina:

| Arquivo | De onde vem | Para que serve |
|---|---|---|
| `memoria/btf_vmlinux` | `/sys/kernel/btf/vmlinux` | Os tipos do kernel daquela compilação: em que posição fica cada campo de cada estrutura |
| `memoria/kallsyms.txt` | `/proc/kallsyms` (precisa de root) | Os endereços dos símbolos naquela inicialização (o KASLR muda a cada boot) |

Com isso a análise localiza o kernel na imagem (pelo texto de versão, confirmado pelo `init_task`), usa a tabela de páginas do kernel para traduzir endereços (4 ou 5 níveis, páginas de 4 KiB, 2 MiB e 1 GiB) e percorre a lista de processos. De cada processo saem: PID, pai, usuário, nome, executável (com o caminho completo, atravessando pontos de montagem), se o executável foi apagado, linha de comando e as regiões de memória, como no `/proc/PID/maps`.

Achados:

| Regra | Severidade | Quando |
|---|---|---|
| `lnx.memoria.processo_oculto` | alta | O processo está na lista do kernel e não na que a coleta fez por `/proc` (`processos/processos_proc.csv`), existia havia mais de 10 minutos quando a memória foi capturada e não estava encerrando. É o sinal de rootkit que esconde processo das ferramentas do sistema |
| `lnx.memoria.regiao_rwx_anonima` | média (baixa em programas que geram código, como Java, Node e navegadores) | Região sem arquivo por trás, com leitura, escrita e execução ao mesmo tempo: onde fica código injetado ou desempacotado |
| `lnx.memoria.exe_apagado` | alta | O executável está apagado segundo a memória, e a listagem por `/proc` não mostrou isso |
| `lnx.memoria.modulo_escondido` | crítica | O módulo do kernel tem registro em `/sys/module` (lido da memória, pelo `module_kset`) e não está na lista de módulos, a que o `lsmod` e o `/proc/modules` mostram. Um módulo só sai dessa lista se ele mesmo se tirar: é o que faz um rootkit de kernel |
| `lnx.memoria.modulo_fora_da_listagem` | alta | O módulo está na lista do kernel, na memória, e não no `/proc/modules` que a coleta guardou (`sistema/modules.txt`). O módulo do LiME, carregado pela própria captura, não conta |
| `lnx.memoria.escuta_oculta` | alta | Um processo com mais de 10 minutos tem uma porta TCP em escuta, no espaço de rede principal da máquina, e a porta não está em `rede/conexoes_proc.csv` |
| `lnx.memoria.soquete_bruto` | média | Soquete bruto ou de pacote (o que um capturador de tráfego usa) aberto por um programa que não está na lista dos que fazem isso no uso normal (DHCP, NetworkManager, tcpdump e outros) |
| `yara.memoria` | alta | Com `-yara`, a regra casou numa região de memória de um processo. O título diz o processo, a faixa de endereços e a proteção |

**Módulos do kernel.** A leitura segue dois caminhos dentro da memória: a lista `modules` (a do `lsmod`) e os objetos de `/sys/module`. O `memoria_modulos.csv` traz cada módulo com endereço, tamanho, estado, se é de fora da árvore do kernel, se não tem assinatura e em qual dos dois caminhos apareceu. Um módulo que apague também o registro em `/sys/module` não é achado por aqui (o Volatility tem `linux.check_modules` e a varredura da área de módulos).

**Soquetes.** Para cada processo, a análise percorre a tabela de arquivos abertos e fica com os que são soquete: família, tipo, estado do TCP, endereços, portas, o número do inode (o mesmo de `/proc/PID/fd` e de `/proc/net/tcp`) e se o soquete é do espaço de rede principal da máquina ou de um contêiner. Vai tudo para o `memoria_soquetes.csv`. Porta em escuta de contêiner não vira achado: o `/proc/net` da coleta não a mostraria de qualquer jeito.

**Trecho injetado.** O conteúdo de cada região anônima com escrita e execução (de programa que não gera código no uso normal) é copiado da imagem para a pasta `memoria_regioes` da análise, um arquivo por região, com SHA-256 em `memoria_regioes.csv`. Limites: 4 MiB por região, 64 regiões, 64 MiB por análise. Página que não estava na memória vem zerada, e a coluna `paginas_lidas` diz quantas vieram de fato. Na coleta com `-amostras`, esses trechos entram no pacote de amostras cifrado. O conteúdo pode ser malicioso: os arquivos são gravados sem permissão de execução, e a pasta da análise deve ser tratada como o pacote de amostras.

**YARA por processo.** Com `-yara`, além dos arquivos da coleta, o `yara` examina as regiões anônimas e as executáveis de cada processo (até 8 MiB por região, 64 MiB por processo, 4 GiB no total, sem contar as páginas vazias do fim de cada região), e o achado diz em qual processo e em qual região a regra casou. Sem isso, uma regra que casa na imagem bruta diz só que o texto está em algum lugar da RAM.

Regra de qualidade: **memória não analisada nunca vira "nada encontrado"**. Se faltar o BTF ou o kallsyms, se o kallsyms vier zerado (coleta sem root), se os símbolos forem de outra inicialização ou se a imagem não for LiME, o relatório traz o aviso "Memória RAM capturada, mas NÃO analisada", com o motivo, e a imagem continua no pacote para o Volatility.

Limites, por ser experimental:

- só x86-64, só Linux com BTF (`CONFIG_DEBUG_INFO_BTF`, padrão nas distribuições atuais);
- módulos, soquetes, trecho injetado e YARA por processo valem, por enquanto, só para a imagem do Linux;
- as regras que comparam com a listagem da coleta (`modulo_fora_da_listagem`, `escuta_oculta`) dependem de a listagem e a imagem serem do mesmo momento: com mais de 5 diferenças sai um aviso, não achados;
- soquete de processo que divide a tabela de arquivos com outro aparece uma vez, no primeiro; conexão que não pertence a processo nenhum (do próprio kernel) não aparece;
- imagem compactada do AVML (`--compress`) não é lida;
- a lista vem de `init_task.tasks`: um rootkit que tira o processo também dessa lista não é visto aqui (o Volatility tem `linux.psscan` para isso);
- mais de 5 processos antigos fora da lista viram um aviso, não achados: é o desenho de coleta feita dentro de contêiner, onde os PIDs são outros;
- página que estava no disco de troca não está na imagem: a linha de comando desse processo fica vazia;
- pacote `.zip`: a imagem é extraída para um arquivo temporário do tamanho da RAM durante a análise;
- conferência: comparado com o `/proc` da própria máquina, no mesmo instante, em máquinas virtuais de laboratório com os kernels 5.15, 6.8 e 7.0 do Ubuntu (`lab/memoria`): processos, regiões, módulos (`/proc/modules` e `/sys/module`), soquetes (`/proc/PID/fd` e `/proc/net/tcp`) e o conteúdo da região injetada; comparado também com o Volatility 3 (2.28.2) em imagens inteiras dos três kernels: lista de processos, regiões de cada processo, soquetes de rede e a região injetada sem nenhuma diferença, e módulos do kernel (com o escondido) iguais nos três; no 7.0 os plugins de módulos do Volatility só rodam com um remendo de uma linha na coluna de marcas do módulo, que o roteiro do laboratório aplica e registra (resultado em lab/ROTEIRO.md, seção 10). A hora de início dos processos (no 5.15 e no 6.8; no 7.0 o Volatility não a informa) e o YARA por processo (nos três) também saíram iguais. Com paginação de 5 níveis o Volatility 2.28.2 não traduz endereços e só a varredura física dele funciona: ela achou os mesmos processos vivos que a nossa leitura. A leitura de uma imagem feita pelo AVML fica no workflow `memoria.yml`.

## Memória RAM do Windows (experimental)

Quando a coleta foi feita com `-memoria` num Windows, a análise lê a imagem bruta do WinPmem (`memoria/ram.raw`, em que a posição no arquivo é o endereço físico).

No Windows a posição dos campos das estruturas do kernel muda a cada atualização, e a máquina não guarda essa informação como o Linux guarda o BTF. Ela vem do PDB público do kernel, que a Microsoft distribui no servidor de símbolos. O Pente-fino guarda só o necessário, num **perfil de símbolos**: três endereços e a posição de 31 campos, num JSON de 2 KB com o nome da identificação do kernel.

- O binário já traz os perfis conferidos (`internal/artefatos/memoria/perfis`; hoje, três: Windows Server 2022, kernel 10.0.20348.587; Windows 10 22H2, kernel 10.0.19041.2006; Windows 11 24H2, kernel 10.0.26100.1742). O perfil vale para aquela compilação exata do kernel: máquina com outra atualização pede o passo abaixo.
- Para outra compilação, na **máquina de análise** (nunca na suspeita):

```sh
pentefino simbolos -saida simbolos coleta.zip     # acha o kernel na imagem, baixa o PDB e grava o perfil
pentefino analisar -simbolos simbolos coleta.zip
```

A imagem pode trazer a identificação de mais de um kernel (o da instalação, ou um arquivo de kernel lido do disco), e nem sempre a mais frequente é a do que estava em execução: o `simbolos` busca uma por vez (até quatro) e para na que localiza o kernel em execução.

O `simbolos` é o único passo da análise que usa a rede. Ele envia ao servidor da Microsoft só a identificação do kernel, que é a mesma para todas as máquinas com aquela atualização do Windows. Sem internet: `pentefino simbolos -listar coleta.zip` mostra a identificação, o PDB é baixado em outra máquina e entra com `pentefino simbolos -pdb ntkrnlmp.pdb`. `-servidor` aponta para um espelho interno.

Como a leitura funciona: uma passada pela imagem acha as tabelas de páginas (pela entrada que aponta para a própria tabela) e a identificação do PDB do kernel. Com o perfil daquela identificação, o kernel é localizado na memória virtual e conferido: o processo inicial tem de ser o System, PID 4. Daí saem a lista de processos ativos (`PsActiveProcessHead`) e, de cada processo, o executável, a linha de comando e as regiões de memória (árvore de VADs, com o arquivo mapeado quando há). Uma segunda passada procura estruturas de processo em toda a memória física, sem depender da lista.

Os módulos do kernel (drivers) são lidos por dois caminhos: a lista de módulos carregados (`PsLoadedModuleList`) e uma varredura da memória física atrás de registros de módulo, sem depender da lista. Registro achado só na varredura quase sempre é resto de módulo já descarregado; ele só conta como escondido se o módulo ainda estiver carregado, isto é, se houver memória mapeada no endereço dele (o cabeçalho do executável com o mesmo tamanho, ou, com o cabeçalho fora da memória, alguma página da faixa). A lista é comparada com a relação que a coleta pediu ao Windows (`sistema/modulos_kernel.csv`, de `NtQuerySystemInformation`). Tudo vai para `memoria_modulos.csv`.

O conteúdo de cada região privada com escrita e execução (fora dos programas que geram código) é copiado da imagem para `memoria_regioes/`, com o SHA-256 em `memoria_regioes.csv`, e entra no pacote de amostras. A leitura segue as entradas de tabela de páginas em transição e as que apontam para uma página compartilhada (entrada protótipo).

Achados:

| Regra | Severidade | Quando |
|---|---|---|
| `win.memoria.processo_oculto` | alta | A varredura achou um processo que não terminou e tem threads, mas não está na lista de processos ativos do kernel. É a técnica de rootkit de tirar o processo da lista (DKOM) |
| `win.memoria.processo_fora_da_listagem` | alta | O processo está na lista do kernel e não na listagem que a coleta pediu ao Windows (`processos/processos.csv`), e existia havia mais de 10 minutos |
| `win.memoria.modulo_escondido` | crítica | A varredura achou o registro de um módulo do kernel que não está na lista de módulos carregados, e o módulo ainda está na memória. É a técnica de rootkit de tirar o driver da lista |
| `win.memoria.modulo_fora_da_listagem` | alta | O módulo está na lista do kernel e não na relação que a coleta pediu ao Windows: quem filtra a resposta do sistema esconde o driver das ferramentas, mas não da memória. O driver de captura de memória fica de fora |
| `win.memoria.regiao_rwx_privada` | média (baixa em programas que geram código: .NET, Java, navegadores, e no antivírus da Microsoft) | Região privada do processo reservada com escrita e execução ao mesmo tempo: onde fica código injetado ou desempacotado |

Processos já terminados cuja estrutura ainda está na memória aparecem no `memoria_processos.csv` (com a hora de saída) e não geram achado. O mesmo vale para o processo pego nascendo ou terminando no instante da captura: o Windows só o põe na lista no fim da criação, então ele está fora da lista, tem threads e quase nenhuma região de memória (menos de cinco). Fica no CSV com o aviso de estrutura incompleta. Isso apareceu numa máquina limpa do laboratório (o atualizador do Edge, criado no mesmo segundo da captura).

Regra de qualidade: se não houver perfil para o kernel da imagem, se o perfil for de outra compilação ou se o kernel não for localizado, o relatório traz "Memória RAM capturada, mas NÃO analisada", com o motivo e o comando a rodar. A leitura nunca segue com os números de outro kernel.

Limites, por ser experimental:

- só x86-64; conferido em três compilações (Windows Server 2022, Windows 10 22H2 e Windows 11 24H2), todas em máquina virtual QEMU, sem a segurança baseada em virtualização (VBS) ligada. Máquina real com VBS ainda não foi conferida;
- a imagem tem de ser a bruta do WinPmem; despejo de falha (`.dmp`) e imagem compactada não são lidos;
- a proteção de uma região é a da reserva: memória reservada como leitura e escrita e depois trocada para execução (`VirtualProtect`) não aparece como `rwx`. O `windows.malfind` do Volatility tem o mesmo limite;
- a varredura só acha a estrutura de processo que está em páginas físicas vizinhas; a que estiver partida entre páginas distantes escapa;
- página que foi para o arquivo de paginação não está na imagem: a linha de comando desse processo fica vazia;
- os módulos do espaço de sessão (`win32k.sys`, `win32kbase.sys`, `win32kfull.sys`, `cdd.dll`) aparecem na lista com "carregado: não": a memória deles só é visível de dentro de um processo com sessão, e a leitura usa as tabelas do System. Não afeta os achados, que só olham "carregado" em módulo fora da lista;
- um driver que se esconde de verdade não foi usado na prova: exigiria carregar código sem assinatura no kernel. O teste tira um driver da lista direto na imagem (`TestModuloTiradoDaLista`). Driver que também apaga o próprio registro e o cabeçalho escapa da varredura;
- processo escondido que quase não tenha regiões de memória (menos de cinco) é tratado como processo incompleto e não gera achado;
- comparado com o Volatility 3 (2.28.2) nas três imagens inteiras do laboratório: lista de processos, lista de módulos do kernel e regiões de cada processo sem nenhuma diferença (resultado em lab/ROTEIRO.md, seção 10). As varreduras usam heurísticas diferentes: a nossa acha processos já terminados e um registro de módulo descarregado que a dele não acha, e a dele traz registros de módulo sem nome que são lixo;
- máquina com proteção por virtualização (VBS) pode não ter o kernel localizado; nesse caso sai o aviso de memória não analisada;
- pacote `.zip`: a imagem é extraída para um arquivo temporário do tamanho da RAM durante a análise, e é lida duas vezes.
