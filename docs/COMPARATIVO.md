# Comparativo medido

O Pente-fino Forense, o UAC, o Velociraptor e o CyLR rodaram nos mesmos cenários do laboratório, em máquinas iguais, e este documento mostra o que cada um trouxe, em quanto tempo e com que tamanho. As medições são de 16/12/2026. Os roteiros estão na pasta [lab/comparativo](../lab/comparativo/LEIAME.md) e os números brutos em `lab/comparativo/resultados/`.

Leia os números com três ressalvas, detalhadas em [Limites](#limites):

- Os cenários são os do laboratório do próprio Pente-fino, que foi ajustado para encontrá-los. As outras ferramentas nunca viram esses cenários.
- O Velociraptor foi usado sem servidor e com uma lista de artefatos escolhida por nós. Não é o uso para o qual ele foi feito.
- O KAPE ficou de fora: o download pede aceite de licença no site do fabricante.

## Resumo

- **No Linux**, o Pente-fino no perfil completo trouxe os 11 cenários e o UAC no perfil `full`, 10. O UAC leva 52 s e gera um pacote de 2,8 MB; o Pente-fino, menos de 1 s e 0,1 MB. A diferença vem de quanto cada um recolhe, e a máquina de teste é pequena demais para prever o tempo numa máquina real.
- **No Windows**, as três ferramentas ficaram a um cenário uma da outra: Pente-fino completo e Velociraptor com 15 de 16, CyLR com 14. O Pente-fino completo foi o mais lento (408 s, contra 153 s do CyLR e 38 s do Velociraptor), e a maior parte desse tempo é a cópia da `$MFT`, do `$LogFile` e das colmeias do registro.
- **Coletar não é apontar.** UAC, CyLR e Velociraptor (neste uso) entregam material para alguém examinar. O Pente-fino entrega também um relatório: sem linha de base, ele apontou sozinho 6 dos 11 cenários do Linux e 11 dos 16 do Windows; com linha de base, 10 e 12.

## Método

### Máquinas

| | Linux | Windows |
|---|---|---|
| Máquina de teste | Contêiner `ubuntu:24.04` com cron, python3 e rsyslog (151 MB, 5.388 arquivos), sem rede | Máquina virtual com Windows 10 22H2 (compilação 19045.2006), 2 processadores, 4 GB de memória, sem rede |
| Estado inicial | Contêiner novo a cada rodada | O disco volta ao estado limpo a cada rodada |
| Cenários simulados | 11 de 14: L2, L11 e L12 pedem systemd, Docker e auditd | 16 de 18: W14 pede Python e W18, uma segunda máquina |
| Repetições | 3 por ferramenta | 3 por ferramenta |

As duas rodam num computador com processador AMD Ryzen 5 7600 e disco NVMe. Cada rodada simula os cenários com o `simular` do [laboratório](../lab/ROTEIRO.md), roda uma ferramenta só e guarda o que ela produziu. Os roteiros do laboratório são apagados do contêiner antes da coleta, para nenhuma ferramenta recolher o texto deles.

### Ferramentas

| Ferramenta | Versão | Como foi chamada |
|---|---|---|
| Pente-fino Forense | a da `main` em 16/12/2026 | `pentefino coletar -perfil rapido` e `-perfil completo`, sem a análise automática; a análise foi medida à parte |
| UAC | 3.5.0 | `./uac -p ir_triage` e `./uac -p full` (só Linux) |
| Velociraptor | 0.77.4 | `velociraptor artifacts collect` com 15 artefatos embutidos no Linux e 17 no Windows, com os parâmetros padrão |
| CyLR | 2.2.0 | `CyLR -od <pasta>`, com a lista de arquivos padrão |

A lista de artefatos do Velociraptor e as somas SHA-256 dos arquivos baixados estão no [LEIAME do comparativo](../lab/comparativo/LEIAME.md).

### O que foi medido

- **Cenário coletado:** o marcador do cenário aparece em algum arquivo do que a ferramenta produziu, depois de abrir zip, tar e gzip. O critério é o mesmo para todas e os marcadores estão no topo do `conferir.py`. Ele diz se o rastro veio, não se está fácil de achar.
- **Cenário apontado:** a ferramenta diz, sem ninguém procurar, que aquilo é suspeito. Só vale para quem entrega análise.
- **Tempo, processador e memória:** do processo de coleta, pela mediana das três rodadas. No Linux, medidos com o `time` do sistema; no Windows, com um roteiro em PowerShell que acompanha o processo principal.
- **Pacote:** o arquivo compactado que se leva embora.

Um cenário só conta se apareceu nas três rodadas.

## Linux

| Ferramenta | Cenários coletados | Tempo da coleta | Processador | Pico de memória | Pacote | Arquivos no pacote |
|---|---|---|---|---|---|---|
| Pente-fino (completo) | 11 de 11 | 0,26 s | 0,28 s | 22 MB | 0,09 MB | 81 |
| Pente-fino (rápido) | 9 de 11 | 0,22 s | 0,22 s | 21 MB | 0,08 MB | 75 |
| UAC (`full`) | 10 de 11 | 52,14 s | 60,20 s | 13 MB | 2,82 MB | 963 |
| UAC (`ir_triage`) | 9 de 11 | 39,19 s | 45,34 s | 11 MB | 2,79 MB | 961 |
| Velociraptor | 4 de 11 | 0,89 s | 2,52 s | 221 MB | 0,05 MB | 56 |
| CyLR | 4 de 11 | 0,69 s | 0,69 s | 44 MB | 0,08 MB | 71 |

| Cenário | Pente-fino (completo) | Pente-fino (rápido) | UAC (`full`) | UAC (`ir_triage`) | Velociraptor | CyLR |
|---|---|---|---|---|---|---|
| L1 Persistência por cron | sim | sim | sim | sim | sim | não |
| L3 Chave SSH adicionada | sim | sim | sim | sim | não | sim |
| L4 Processo com binário apagado do disco | sim | sim | sim | sim | sim | não |
| L5 Porta em escuta | sim | sim | sim | sim | sim | não |
| L6 Conta local nova com privilégio | sim | sim | sim | sim | sim | sim |
| L7 Ferramenta em pasta temporária oculta | sim | sim | sim | sim | não | não |
| L8 Binário SUID plantado | sim | sim | sim | sim | não | não |
| L9 Falhas de login nos logs | sim | sim | sim | sim | não | sim |
| L10 Download pelo navegador (histórico) | sim | não | sim | não | não | sim |
| L13 Script na pasta do site | sim | não | sim | sim | não | não |
| L14 Cron que chama script com comando suspeito | sim | sim | não | não | não | não |

O que os números mostram:

- **O UAC é o mais abrangente dos concorrentes** e pegou 10 cenários sem ter sido feito para eles. Só não trouxe o conteúdo do script que o cron chama (L14): ele copia o arquivo do cron, mas não segue o caminho que está escrito ali.
- **O UAC troca tempo e tamanho por material.** O pacote dele tem cópias de 490 arquivos de `/usr`, a lista de todos os arquivos do disco com datas, hashes MD5 e SHA-1 dos executáveis e dados de cada processo, inclusive o texto extraído da memória. Ele é um roteiro de shell que chama centenas de comandos do sistema, e os 45 a 60 s de processador vêm daí. O Pente-fino é um binário só, lê o `/proc` e os arquivos direto e recolhe listas mais restritas.
- **O contêiner favorece o Pente-fino no tempo.** Ali não há systemd, journal nem Docker, e os comandos que ele chamaria falham na hora. Numa máquina real o tempo sobe.
- **O Velociraptor ficou em 4 por causa do modo de uso.** Com os parâmetros padrão e sem servidor, três dos artefatos pedidos voltaram vazios (`Linux.Ssh.AuthorizedKeys`, `Linux.Syslog.SSHLogin` e `Linux.Sys.LastUserLogin`) e o de SUID só olha `/usr/bin`. Um coletor montado por quem conhece a ferramenta traria mais.
- **O CyLR copia uma lista fixa de arquivos** e não registra o estado vivo da máquina: processos e portas ficam de fora (L4, L5).

## Windows

| Ferramenta | Cenários coletados | Tempo da coleta | Processador | Pico de memória | Pacote | Arquivos no pacote |
|---|---|---|---|---|---|---|
| Pente-fino (completo) | 15 de 16 | 408,25 s | 73,21 s | 80 MB | 50,53 MB | 187 |
| Pente-fino (rápido) | 13 de 16 | 72,62 s | 14,19 s | 79 MB | 5,09 MB | 159 |
| Velociraptor | 15 de 16 | 37,58 s | 44,82 s | 344 MB | 9,64 MB | 45 |
| CyLR | 14 de 16 | 152,97 s | 14,90 s | 56 MB | 59,93 MB | 506 |

| Cenário | Pente-fino (completo) | Pente-fino (rápido) | Velociraptor | CyLR |
|---|---|---|---|---|
| W1 Ferramenta deixada em pasta pública | sim | sim | sim | sim |
| W2 Persistência por chave Run | sim | sim | sim | sim |
| W3 Persistência por tarefa agendada | sim | sim | sim | sim |
| W4 Serviço novo fora do System32 | sim | sim | sim | sim |
| W5 PowerShell com comando codificado | sim | sim | sim | sim |
| W6 Exclusão no Microsoft Defender | sim | sim | sim | sim |
| W7 Porta em escuta | sim | sim | sim | não |
| W8 Persistência por assinatura WMI | sim | sim | sim | sim |
| W9 Conta local nova no grupo Administradores | sim | sim | sim | sim |
| W10 Consulta DNS a domínio suspeito | não | não | não | não |
| W11 Tentativas de login com falha | sim | sim | sim | sim |
| W12 Programa executado e apagado | sim | sim | sim | sim |
| W13 Documento aberto (atalho recente) | sim | sim | sim | sim |
| W15 Script na pasta do site | sim | não | sim | sim |
| W16 Programa com datas adulteradas | sim | sim | sim | sim |
| W17 Cifragem em massa e nota de resgate | sim | não | sim | sim |

O que os números mostram:

- **As três ferramentas trazem quase tudo.** O Velociraptor, com os artefatos do Windows, entrega os dados já convertidos em JSON. O CyLR entrega os arquivos crus (`$MFT`, `$LogFile`, colmeias do registro, logs de eventos) e nada do estado vivo, por isso não tem a porta em escuta (W7).
- **Ninguém trouxe a consulta DNS (W10).** A máquina não tem rede, a consulta falha e o Windows não guarda a falha no cache. O cenário foi simulado, mas não deixou rastro que uma coleta pudesse levar.
- **O Pente-fino completo é o mais lento.** Dos 408 s, 92 s são a cópia da `$MFT`, 59 s a da colmeia `SOFTWARE` e 49 s a do `$LogFile`, e o fechamento do pacote leva mais uns 90 s. O CyLR copia arquivos equivalentes em 153 s. É um ponto a melhorar na leitura crua do disco.
- **O perfil rápido é mais raso.** Ele não recolhe a `$MFT` nem o diário USN, e por isso não traz o script na pasta do site (W15) nem a cifragem em massa (W17).
- **O pico de memória do Velociraptor é o maior** (344 MB), e o processador gasto por ele passa do tempo de relógio porque ele trabalha em paralelo.

## Coletar não é apontar

A tabela de cenários coletados mede se o rastro está no pacote. Achar esse rastro é outro trabalho. O UAC e o CyLR entregam arquivos; o Velociraptor, neste uso, entrega tabelas em JSON. Nos três, alguém precisa abrir o resultado e saber o que procurar, ou levar o pacote a outra ferramenta.

O Pente-fino analisa o pacote e escreve um relatório com achados. Quantos cenários ele apontou sozinho:

| | Linux, completo | Linux, rápido | Windows, completo | Windows, rápido |
|---|---|---|---|---|
| Coletados | 11 de 11 | 9 de 11 | 15 de 16 | 13 de 16 |
| Apontados sem linha de base | 6 | 3 | 11 | 6 |
| Apontados com linha de base | 10 | 7 | 12 | 8 |
| Tempo da análise | 0,02 s | 0,02 s | 2,3 s | 1,0 s |

A linha de base é uma coleta da mesma máquina feita antes do ataque. Com ela, tudo o que é novo vira achado, e por isso a diferença é grande.

O que ficou sem apontar, mesmo com linha de base:

- **Falhas de login (L9 e W11):** os cenários geram três falhas, abaixo do número que a regra de força bruta exige.
- **PowerShell com comando codificado (W5):** o evento está no pacote, mas nenhum achado cita o comando codificado.
- **Documento aberto (W13):** o atalho recente é recolhido e aparece na linha do tempo. Abrir um documento não é suspeito por si só.
- **No perfil rápido,** o que depende de artefato que ele não recolhe: SUID, histórico do navegador e pasta do site no Linux; `$MFT` e diário USN no Windows, de onde saem o programa executado e apagado (W12), a pasta do site (W15), as datas adulteradas (W16) e a cifragem em massa (W17).

## Integridade e passos até o resultado

| | Pente-fino | UAC | Velociraptor (neste uso) | CyLR |
|---|---|---|---|---|
| Comandos para coletar | 1 | 1 | 1, com a lista de artefatos | 1 |
| O que sai | Pasta e zip com manifesto | Um `.tar.gz` e um arquivo de registro | Um zip com tabelas JSON | Um zip com os arquivos copiados |
| Prova de integridade | SHA-256 de cada arquivo no manifesto, `SHA256SUMS`, soma do zip e cadeia de custódia; assinatura opcional | MD5 e SHA-1 do pacote no arquivo de registro | Nenhum arquivo de soma ao lado do zip | Nenhum arquivo de soma ao lado do zip |
| Até um resultado legível | 1 comando (`pentefino analisar`) gera o relatório | Exame manual ou outra ferramenta | Consulta às tabelas ou servidor do Velociraptor | Conversão dos arquivos crus por outra ferramenta |

A linha "prova de integridade" descreve o que apareceu na pasta de saída destas rodadas. O Velociraptor com servidor registra a coleta de outras formas, que não foram testadas aqui.

## Limites

- **Viés dos cenários.** Os cenários são os do laboratório do Pente-fino, e as regras e os perfis dele foram escritos olhando para eles. O resultado "todos os cenários" era esperado e não mede cobertura fora do laboratório.
- **Máquina de teste do Linux pequena.** Um contêiner de 151 MB, sem systemd, journal, Docker nem auditd. Os tempos não valem para um servidor real, e três cenários do laboratório nem puderam ser simulados.
- **Uma versão de cada sistema.** Só Ubuntu 24.04 e Windows 10 22H2. Windows 11, Windows Server e outras distribuições não entraram.
- **Velociraptor fora do uso normal.** Sem servidor, sem coletor offline montado e sem artefatos da comunidade. Outra lista de artefatos mudaria o resultado, para mais ou para menos.
- **KAPE ausente.** É a referência no Windows e não foi medido.
- **Critério generoso com arquivo cru.** No Windows, um nome de arquivo dentro da `$MFT` ou do `$LogFile` crus conta como cenário coletado, embora só vire informação depois de convertido por outra ferramenta.
- **Registro do PowerShell descontado.** O roteiro de simulação liga o registro de blocos de script, e o texto do próprio roteiro fica gravado ali. Esse registro só vale para o cenário W5; nos outros, o conferidor o ignora, e os achados tirados dele não contam como apontados.
- **Memória no Windows.** O pico é só do processo principal. O Pente-fino abre processos do PowerShell durante a coleta, e eles não entram na conta.
- **Análise medida em outra máquina.** No Windows, a análise rodou no computador que hospeda a máquina virtual, que é mais rápido que ela.
- **Poucas repetições.** Três rodadas por ferramenta. A diferença entre a mais rápida e a mais lenta ficou abaixo de 10% na maioria, e chegou a 17% no Velociraptor no Windows e a 22% no CyLR no Linux, onde a coleta dura menos de 1 s.

## Como repetir

O passo a passo, as versões e as somas dos arquivos baixados estão no [LEIAME do comparativo](../lab/comparativo/LEIAME.md). As ferramentas de terceiros rodam só dentro do contêiner e da máquina virtual.
