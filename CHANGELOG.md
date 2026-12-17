# Histórico de mudanças

O formato segue o [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e as versões seguem o [Versionamento Semântico](https://semver.org/lang/pt-BR/).

## [Não publicado]

Fase 4 do plano: interoperabilidade e lançamento.

### Alterado
- **As regras de contêiner mudaram de nome:** `lnx.docker.raiz_montada`, `lnx.docker.privilegiado` e `lnx.docker.soquete` passam a ser `lnx.conteiner.raiz_montada`, `lnx.conteiner.privilegiado` e `lnx.conteiner.soquete`, porque valem também para Podman e para o runtime do Kubernetes. Exceção da equipe escrita com o nome antigo precisa ser refeita. Cada contêiner recebe agora um só achado de configuração, o mais grave, e os contêineres do espaço `kube-system` ficam em baixa.
- **A ferramenta passa a se chamar Pente-fino Forense.** O comando é `pentefino` (antes `triagem`) e o repositório, `pentefino-forense`. Mudam junto: os binários das releases (`pentefino_linux_amd64`, `pentefino_windows_amd64.exe` e os de ARM), os nomes padrão dos arquivos de chave (`pentefino_chave_privada.pem`, `pentefino_cifra_chave_publica.txt`), a variável `PENTEFINO_SENHA` do `remoto` (antes `TRIAGEM_SENHA`), o campo `ferramenta` do manifesto, os tipos da exportação (`pentefino:alerta`, `dataset` `pentefino.*`) e o objeto `pentefino` do aviso da central. Pacotes coletados por versões anteriores continuam sendo verificados e analisados. As marcas dos cenários do laboratório também mudam (`pentefino-lab`, usuário `labpentefino`). As entradas antigas deste histórico mantêm o nome da época.

### Corrigido
- **Memória do Windows: processo pego no meio da criação virava "processo oculto" (alta).** Numa máquina limpa de laboratório, o atualizador do Edge, criado no mesmo segundo da captura, estava fora da lista do kernel com threads e uma região de memória só. Estrutura assim (menos de cinco regiões) passa a sair no CSV com aviso, sem achado.
- **YARA na memória deixava processos de fora sem avisar:** as regiões gravadas para o `yara` paravam em 1 GiB, quase todo gasto com bibliotecas repetidas e páginas vazias. Agora a região sem página nova não é gravada, página vazia não ocupa disco, o limite é de 4 GiB de conteúdo e, se for atingido ou a leitura falhar, o relatório avisa.
- **Memória do Windows: imagem com restos de outro kernel.** Quando a identificação mais frequente na imagem não era a do kernel em execução, o aviso de símbolos faltando citava só ela, e o `pentefino simbolos` preparava só o primeiro perfil. O aviso passa a citar todas as que estão sem perfil, e o `simbolos` segue para a próxima identificação até o kernel em execução ser localizado. A imagem LiME aceita até 65 mil faixas (eram 4 mil).
- **SRUM do Windows 11 saía vazio:** o leitor ESE recusava o `SRUDB.dat` do Windows 11 24H2 ("página com número de tags inválido"). Em páginas de 4 e 8 KiB o contador de tags só usa os 12 bits de baixo, e o Windows 11 liga uma marca nos de cima. Achado pela conferência com o SrumECmd; entrou um banco do Windows 11 nos dados de teste.
- **Pacote coletado no Windows 11 reprovado no `verificar` fora do Windows:** lá a pasta do sistema aparece ora como `C:\WINDOWS`, ora como `C:\Windows`; o manifesto ficava com uma grafia e os arquivos com outra, e a conferência num sistema que distingue maiúsculas acusava arquivos ausentes (e a análise perdia o Amcache). O coletor passa a usar uma grafia só por pasta, e a análise procura os arquivos de pacote de Windows sem distinguir maiúsculas.
- **A coleta acusava a si mesma:** o PowerShell com comando codificado que o coletor abre para listar processos aparecia como "Processo com linha de comando suspeita" (alta). Processos que descendem do coletor não viram mais achado.
- **Instalação do Windows virava alerta:** contas, grupos e serviços criados pelo instalador saíam como achado alto ou médio em máquina recém-instalada. A coleta grava a data de instalação (`sistema/instalacao.txt`, artefato novo `sistema.instalacao`) e esses eventos, até uma hora em torno dela, saem como informativos. Serviço em pasta suspeita não é rebaixado.
- **Relatório e rascunho da ANPD em tela estreita:** um SHA-256 no meio do texto não quebrava e passava da margem. Palavra comprida agora quebra na largura disponível.
- **Contagem de dependências na documentação:** o README e o docs/DESENHO.md falavam em duas; são cinco diretas. A imagem do relatório no README também foi refeita, porque mostrava o nome antigo da ferramenta.
- Teste do cache de reputação deixava de passar no Windows (exigia permissão de arquivo do Unix).

### Adicionado
- **Comparativo medido:** o Pente-fino, o UAC 3.5.0, o Velociraptor 0.77.4 e o CyLR 2.2.0 rodaram nos mesmos cenários do laboratório, num contêiner Ubuntu 24.04 e numa máquina virtual com Windows 10, três vezes cada. O docs/COMPARATIVO.md traz cenários coletados, tempo, memória, tamanho do pacote, o que a análise apontou sozinha e os limites da medição (cenários do próprio laboratório, Velociraptor sem servidor, KAPE ausente). Os roteiros estão em `lab/comparativo`. A bateria do Windows foi refeita depois de corrigido o volume de saída da máquina virtual, que estava ligado como USB 1.1 e inflava os tempos (o perfil completo aparecia com 408 s; leva 54 s).
- **PowerShell com comando codificado:** a análise passa a apontar o PowerShell aberto com `-EncodedCommand` (regra `win.evento.powershell_codificado`), lendo a linha de comando que o evento 400 do log clássico guarda e mostrando o comando decodificado. As chamadas da própria coleta ficam de fora. Era o cenário W5 do laboratório, que vinha no pacote sem achado.
- **`-direto-no-zip` medido em destino lento:** com o volume de saída a cerca de 1 MB por segundo, o perfil completo no Windows leva 401 s e, com a opção, 216 s (mediana de três rodadas). O laboratório ganhou `SAIDA_LENTA=1` para repetir a medida.
- **Manual com as capturas refeitas:** o roteiro de demonstração rodou de novo com a versão atual, e as telas, as saídas de terminal e os produtos de exemplo foram regravados. O manual passa a citar os pacotes de instalação, os arquivos da análise de memória e o comparativo, e a seção de limites deixa de dizer que a imagem de memória não é analisada.
- **`coletar -direto-no-zip`:** grava os artefatos direto no `.zip`, sem a pasta aberta ao lado. A coleta escreve várias vezes menos no destino (52 MB em vez de 368 MB no perfil completo do Windows 10 do laboratório), o que decide o tempo em pendrive lento e em pasta de rede. O pacote tem o mesmo manifesto e passa no `verificar` do mesmo jeito. Se a coleta for interrompida à força, o `.zip` fica incompleto.
- **Site de documentação:** `go run ./cmd/site -saida site` gera um site estático do README e dos documentos de `docs/`, com a mesma identidade do relatório, menu por assunto e índice em cada página. Não tem JavaScript nem carrega nada de fora: abre direto da pasta. O workflow `site.yml` o publica no GitHub Pages quando sai uma release.
- **Pacotes de instalação na release:** `.deb` e `.rpm` (amd64 e arm64), imagem de contêiner da central no formato OCI (usuário sem privilégio, só o binário) e manifestos para winget, Scoop e Homebrew. São montados pelo próprio projeto (`cmd/pacotes`), de forma reproduzível, e entram no `SHA256SUMS` assinado. Uso em docs/RELEASE.md, seção "Instalar por pacote".
- **Contêineres e Kubernetes (Linux):** a coleta passa a trazer o grupo de controle e os espaços de nomes de cada processo (`processos/isolamento.csv`), a camada gravável de cada contêiner em execução, de qualquer runtime (`conteineres/camadas.jsonl`), o inventário do Podman e do runtime do nó (`crictl`: pods, contêineres, inspeção e imagens), alterações, processos e eventos do Docker, os manifestos de pods estáticos, a configuração do kubelet, o log de auditoria do servidor da API e o registro do kubelet. Chaves e credenciais do cluster não são copiadas. Achados novos: processo de contêiner fora do isolamento (`lnx.conteiner.fuga`), programa que não veio da imagem (`lnx.conteiner.binario_novo`), capacidade perigosa, pasta sensível montada, e no nó de Kubernetes pod estático fora dos componentes do cluster, kubelet aberto, pod com acesso à máquina criado, comando executado em pod, papel de administrador concedido, segredos lidos, acesso anônimo aceito e pedidos negados em série (`lnx.k8s.*`). Perfil de coleta `conteineres`. Provado num Docker isolado (5 cenários) e num cluster `kind` de um nó (8 cenários), com a máquina limpa sem alerta alto: `lab/conteineres` e lab/ROTEIRO.md, seção 11. Detalhe e limites em docs/ANALISE.md.
- **Memória do Linux conferida com o Volatility 3:** `lab/memoria/volatility.sh` monta a tabela de símbolos a partir do pacote de depuração do kernel e roda o Volatility 3 em contêiner; `lab/conferir_volatility.py` ganhou o modo Linux. `lab/memoria/gerar.sh` aceita `NUCLEO=` para gerar a imagem com um kernel que tenha pacote de depuração publicado. Nos kernels 5.15, 6.8 e 7.0, processos, regiões, soquetes e a região injetada saíram sem diferença; os módulos (com o escondido) iguais nos três. No 7.0 os plugins de módulos do Volatility 2.28.2 só rodam com um remendo de uma linha, que o roteiro aplica no contêiner e deixa registrado. A hora de início dos processos e o YARA por processo (`linux.vmayarascan`) entraram na comparação e saíram iguais; com paginação de 5 níveis o Volatility não lê a imagem, e só a varredura física dele pôde ser comparada (mesmos processos vivos). Resultado em lab/ROTEIRO.md.
- **Memória do Windows conferida com o Volatility 3:** `lab/memoria/windows/volatility.sh` roda o Volatility 3 em contêiner sobre a imagem e `lab/conferir_volatility.py` compara com a nossa análise. Nas três imagens do laboratório (Server 2022, Windows 10 e 11), lista de processos, lista de módulos do kernel e regiões de cada processo saíram sem nenhuma diferença. Resultado em lab/ROTEIRO.md.
- **Memória do Windows mais funda (experimental):** a análise da imagem de memória passa a ler os módulos do kernel (drivers) pela lista do kernel e por uma varredura da memória física, e acusa o driver tirado da lista que continua carregado (`win.memoria.modulo_escondido`, crítica) e o que a relação pedida ao Windows não mostrou (`win.memoria.modulo_fora_da_listagem`, alta; a coleta ganhou o artefato `sistema.modulos_kernel`). O conteúdo das regiões privadas com escrita e execução é copiado para `memoria_regioes/` e entra no pacote de amostras, e o `-yara` examina as regiões de cada processo também no Windows. Conferido com o que o próprio Windows informou em Server 2022, Windows 10 e Windows 11: 123, 153 e 162 módulos, todos iguais em nome, endereço e tamanho. Os perfis de símbolos ganharam cinco campos: perfil gravado por versão anterior precisa ser gerado de novo com `pentefino simbolos`.
- **Memória do Linux mais funda (experimental):** a análise da imagem de memória passa a ler os módulos do kernel por dois caminhos e acusa o que se tirou da lista (`lnx.memoria.modulo_escondido`, crítica) e o que a listagem da coleta não mostrou; lê os soquetes de cada processo e acusa porta em escuta que o `/proc/net` não mostrou e soquete de captura de tráfego em programa fora do esperado; copia o conteúdo das regiões injetadas para a pasta `memoria_regioes` da análise e para o pacote de amostras; e, com `-yara`, examina as regiões de cada processo e diz em qual a regra casou (`yara.memoria`). Arquivos novos: `memoria_modulos.csv`, `memoria_soquetes.csv`, `memoria_regioes.csv`. Conferido com o `/proc` da própria máquina nos kernels 5.15, 6.8 e 7.0. Detalhes e limites em docs/ANALISE.md.
- **`pentefino conter`:** contenção que pode ser desfeita, na máquina já coletada. Isola a rede mantendo o endereço da equipe (nftables no Linux, Firewall do Windows), bloqueia conta local e suspende processo. Só roda apontando o pacote selado daquela máquina, que é conferido antes; mostra o que vai fazer e como desfazer e pede confirmação; recusa o que cortaria o acesso de quem opera. Cada medida vai para `<pacote>_contencao.jsonl`, ao lado do pacote, com o estado anterior e as linhas encadeadas por hash, e o arquivo pode ser assinado (`-chave`). `-desfazer` devolve o estado de antes e `-estado` lista o que está ativo. O assistente mostra o comando pronto ao fim da coleta. Detalhes e limites em docs/CONTER.md.
- **`pentefino explicar` (opcional):** pede a um modelo de linguagem um texto em linguagem comum sobre os achados de uma análise e grava `parecer.md`, marcado como texto gerado. Por padrão usa um Ollama na própria máquina; com `-externo`, a API da Anthropic, com aviso e confirmação. O modelo recebe só um resumo, com máquinas, usuários, endereços, domínios, hashes e caminhos trocados por apelidos e senhas omitidas; o texto enviado fica em `parecer_enviado.txt` e a tabela de volta não sai da máquina. Nunca roda na coleta. Detalhes e limites em docs/EXPLICAR.md.
- **Central com casos:** os pacotes com o mesmo `-caso` viram um caso, com página própria no painel: máquinas por ordem de risco, consolidado só daquele caso (mapa do incidente e linha do tempo única) e a condução pela equipe, com estado, responsável e anotações. Os registros vão para `casos.jsonl`, só de acréscimo, com data e autor, e nunca tocam em pacote ou relatório. Token com rótulo `leitura:` só abre o painel. Detalhes em docs/CENTRAL.md.
- **Relatório interativo:** os achados ganharam busca (inclusive nas evidências) e filtros por técnica do ATT&CK, categoria e origem da regra, somados aos de severidade, e um botão que leva do achado ao que aconteceu em volta dele na linha do tempo. A linha do tempo deixou de parar em 20 mil eventos: vai inteira no relatório (limite de segurança de 250 mil), em formato compacto, com seleção de intervalo (Shift e clique), aproximação e termo buscado realçado. Conferido num navegador com 100 mil eventos: abre em menos de um segundo e a busca responde em menos de meio segundo.
- **Conferência com as ferramentas de Eric Zimmerman em máquina virtual local** (`lab/vm/tarefas/conferencia.cmd`): o que o workflow `conferencia.yml` faz num runner, agora no Windows 10 e no 11, e com uma comparação nova, SRUM x SrumECmd. As onze comparações batem nos dois sistemas (resultado em lab/ROTEIRO.md). O workflow passa a instalar o .NET 10, que as ferramentas agora exigem.
- **Laboratório Windows em máquina virtual local (`lab/vm`):** instalação limpa, roteiro do laboratório e testes do Go dentro de Windows 10 e 11 sem rede, para quando a CI não estiver disponível. Resultado em lab/ROTEIRO.md: máquina limpa sem alerta alto e 15 de 18 cenários nos dois sistemas.

- **Memória RAM do Windows 10 e do Windows 11:** o binário passa a trazer também os perfis de símbolos do Windows 10 22H2 (kernel 10.0.19041.2006) e do Windows 11 24H2 (10.0.26100.1742), conferidos com a lista de processos do próprio sistema em máquinas de laboratório: 73 e 128 processos, nenhum diferente. O laboratório `lab/memoria/windows` instala os dois com `SISTEMA=cliente` e passa a copiar a memória inteira quando a máquina tem 3,5 GB ou mais.

- **Leitura própria da memória RAM do Windows (experimental):** a análise lê a imagem bruta do WinPmem (`memoria/ram.raw`): acha as tabelas de páginas e a identificação do kernel, localiza o kernel e tira dele a lista de processos, o executável, a linha de comando e as regiões de memória (VADs) de cada um. Uma varredura da memória física procura estruturas de processo fora da lista do kernel. Achados novos: `win.memoria.processo_oculto` (processo ativo tirado da lista do kernel), `win.memoria.processo_fora_da_listagem` (está na memória e a listagem da coleta não mostrou) e `win.memoria.regiao_rwx_privada` (memória privada com escrita e execução; baixa em programas .NET, Java, navegadores e no antivírus). Os números de cada compilação do kernel vêm de um perfil de símbolos: o binário traz o do Windows Server 2022 (10.0.20348.587) e o comando novo `pentefino simbolos` gera o de qualquer outra, baixando o PDB público do kernel na máquina de análise (`analisar -simbolos pasta`). Sem perfil, o relatório avisa "memória capturada, mas NÃO analisada" e diz o que rodar. Conferido com a lista de processos do próprio Windows numa máquina de laboratório (`lab/memoria/windows`). Só x86-64.

- **Leitura própria da memória RAM do Linux (experimental):** com `-memoria`, a coleta no Linux passa a guardar também os tipos do kernel (`memoria/btf_vmlinux`) e os endereços dos símbolos (`memoria/kallsyms.txt`). Com eles a análise lê a imagem LiME sem pacote de símbolos: acha o kernel, traduz endereços (tabela de páginas de 4 e de 5 níveis) e tira das estruturas do kernel a lista de processos, o executável, a linha de comando e as regiões de memória de cada um (`memoria_processos.csv` e seção "Memória RAM" no relatório). Achados novos: `lnx.memoria.processo_oculto` (processo que está na memória e não na listagem por /proc), `lnx.memoria.regiao_rwx_anonima` (memória anônima com escrita e execução) e `lnx.memoria.exe_apagado`. Se a imagem não puder ser lida, o relatório avisa "memória capturada, mas NÃO analisada" com o motivo. Conferido com o `/proc` de máquinas de laboratório nos kernels 5.15, 6.8 e 7.0 (`lab/memoria`). Só x86-64; Windows ainda não.

- **Assinatura com certificado ICP-Brasil (A1):** `coletar`, `assinar` e `analisar` ganham `-certificado arquivo.pfx` (senha na variável `PENTEFINO_SENHA_CERT`). O pacote recebe uma assinatura CMS destacada no perfil CAdES-BES (`<pacote>.zip.p7s`) e o `relatorio_tecnico.pdf` sai assinado por dentro (PAdES), com o carimbo do tempo embutido quando `-tsa` é informado. O `pentefino verificar` confere o `.p7s` e o PDF assinado: conteúdo, assinatura, titular e cadeia até uma autoridade raiz (`-raizes` informa raízes a mais). O `.p7s` acompanha o pacote no envio, na central e no `decifrar`. Dependência nova: `software.sslmate.com/src/go-pkcs12`, para abrir o `.pfx`. A assinatura declara a política AD-RB da ICP-Brasil (v2.3 no CAdES, v1.1 no PAdES) quando o certificado é da ICP-Brasil, e o binário embute as raízes v5 e v10 (origem e hashes em `internal/assinatura/raizes/LEIAME.md`). Limites em docs/ASSINATURA.md: A3 fora, demais raízes só com `-raizes`, revogação não consultada.

- **Mapa do incidente entre máquinas:** a análise de cada máquina passa a gravar `acessos.csv`, com os logons vindos de outros endereços (Windows: eventos 4624 de rede e de RDP, 4625, 4648 e as sessões de terminal 21 e 25; Linux: logins do sshd no `auth.log`, no `secure` e no journal, e sessões do wtmp e do btmp). O `pentefino consolidar` cruza os acessos de todas as coletas, troca endereço por nome de máquina com as interfaces coletadas e mostra, no `consolidado.html`, o desenho de quem acessou quem (SVG gerado pela própria ferramenta), a tabela das setas, as contas que entraram em três máquinas ou mais em até uma hora e uma linha do tempo única de todas as máquinas, com filtro por máquina. Endereço interno de onde veio acesso e que não está na consolidação aparece como "não coletada: colete esta". O mesmo vai para o `consolidado.json` (`mapa_do_incidente`). No laboratório, `lab/remoto/saltar.sh` faz dois saltos por SSH entre as máquinas de teste.

- **Quanto saiu pela rede (SRUM):** leitor próprio de bancos ESE e do `SRUDB.dat`, o monitor de uso de recursos do Windows. A análise mostra os programas que mais enviaram dados pela rede (seção "Uso de rede por programa", `uso_de_rede.csv`, eventos na linha do tempo) e cria os achados `win.srum.ferramenta_de_transferencia` (alta), `win.srum.envio_de_pasta_suspeita` (alta) e `win.srum.envio_volumoso` (média), com o volume no título. O rascunho da ANPD passa a trazer o volume somado dos programas apontados. `pentefino interpretar` lê `SRUDB.dat` e, com `-tipo ese`, qualquer banco ESE. O leitor foi conferido valor por valor com a biblioteca dissect.esedb (`lab/conferir_ese.py`, job novo no `conferencia.yml`). Cenário W18 (opcional) no laboratório. Explicação e limites em docs/ANALISE.md.
- `pentefino interpretar` passa a escrever inteiros acima de 2^53 (FILETIME, LUID) sem arredondar.

- **Alcance da cifragem (ransomware):** quando o diário USN mostra centenas de arquivos de tipos diferentes ganhando a mesma extensão em pouco tempo, a análise mede a extensão, o número de arquivos e pastas, o início e o fim, as pastas, os tipos e os perfis de usuário mais atingidos e a possível nota de resgate. Sai o achado crítico `win.ransomware.cifragem_em_massa` (T1486), a seção "Alcance da cifragem" no relatório e no PDF, o campo `alcance_cifragem` no `achados.json` e um parágrafo com esses números no rascunho da ANPD. A mesma nota criada em muitas pastas, sem troca de extensão medida, vira `win.ransomware.nota_em_varias_pastas` (alta). Cenário W17 no laboratório. Regras e limites em docs/ANALISE.md.

- **Datas adulteradas (timestomping):** a análise compara, na `$MFT`, a data de criação que o Windows mostra (`$STANDARD_INFORMATION`) com a que o sistema de arquivos gravou (`$FILE_NAME`). Programa ou script com criação mostrada anterior à real e em segundo exato vira o achado "Datas possivelmente adulteradas" (`win.evasao.datas_adulteradas`, T1070.006, severidade média), que entra na linha do tempo pela data real. `pentefino interpretar -tipo mft` passa a ler a `$MFT` e mostra os dois jogos de datas. Cenário W16 no laboratório; conferência das datas com o MFTECmd no `conferencia.yml`. Explicação e limites em docs/ANALISE.md.

- **Manual completo** em docs/MANUAL.md: a ferramenta inteira num documento só, com as telas, os relatórios e os registros de uma execução real de ponta a ponta. O roteiro da execução, a saída de cada comando e os arquivos gerados estão em docs/exemplos/demonstracao.

- `triagem central`: processo que fica na máquina da equipe e trata sozinho cada pacote que chega, por pasta vigiada ou por HTTP (o mesmo `PUT` do `coletar -enviar`, com token e TLS). Confere hash, selo e assinatura, decifra, analisa, refaz o consolidado e o índice, e avisa por webhook; o que falha na conferência vai para a quarentena com o motivo. Painel só de leitura com `-painel`. O pacote de amostras nunca é decifrado. Guia em docs/CENTRAL.md.

- Exceções da equipe (`-excecoes arquivo.yaml`, em `analisar`, `coletar` e `consolidar`): achados já investigados saem da lista principal, da nota de risco e da história, mas ficam em "Achados aceitos pela equipe" no relatório, no PDF e no JSON, com motivo, autor e validade. `triagem excecoes -validar [-testar <coleta>]`.
- Hashes conhecidos (`-hashes-bons`, lista gerada por `triagem hashes -de <coleta limpa>`): achado só com arquivos conhecidos desce um nível. Os achados ganham os campos `hashes`, `arquivo_conhecido` e `reputacao_maliciosa`.
- Consulta opcional de reputação (`-reputacao virustotal|malwarebazaar`, só na análise): envia apenas o hash, com cache, limite de consultas e chave por variável de ambiente; arquivo malicioso sobe o achado para crítica. Guia em docs/REPUTACAO.md.

- `coletar -raiz <pasta>`: coleta de um disco montado (máquina desligada ou imagem), com `-so` e `-host`. Entram os artefatos que são arquivos, no mesmo desenho da coleta viva (EVTX e colmeias do registro lidos direto do disco); o que exige a máquina ligada fica ignorado com o motivo. Disco de Windows pode ser lido num Linux. Links simbólicos são resolvidos dentro do disco. Manifesto, cadeia de custódia e relatório registram a origem.
- `coletar -amostras <chave pública>`: copia os arquivos apontados pelos achados de severidade alta ou crítica para um pacote à parte, sempre cifrado (`<coleta>_amostras.zip.age`), com manifesto próprio (caminho, SHA-256, achados de origem, hash do pacote principal). Os achados ganham o campo `arquivos_na_maquina`. Guia em docs/DISCO_E_AMOSTRAS.md.

- Regras de achado da equipe em YAML: `analisar -regras <pasta>` e `coletar -regras <pasta>` aplicam detecções próprias sobre o pacote, sem mexer no código. Cada regra aponta arquivos do pacote, o formato (linhas, CSV ou JSON por linha) e as condições (`contem`, `igual`, `regex`, `ausente`, com `todas`, `qualquer` e `exceto`). `triagem regras -validar <pasta> [-testar <coleta>]` confere as regras e mostra o que achariam. Guia em docs/REGRAS.md, com exemplos.

- História do incidente: o relatório (HTML, `relatorio_tecnico.pdf` e `achados.json`) passa a trazer "o que aconteceu, em ordem": os achados de severidade média ou maior pela data e pela etapa do ataque (entrada, execução, permanência, ocultação de rastros, saída de dados...), seguidos de "o que esta história não diz" (lacunas, como a falta de indício de como o acesso começou), "o que fazer agora" e "o que não fazer", conforme as etapas encontradas. É hipótese de trabalho montada sobre os achados; não acrescenta detecção nova.

- Assistente de coleta: abrir o executável com duplo clique (ou `triagem` sem argumentos num terminal, ou `triagem assistente`) faz quatro perguntas em linguagem comum, escolhe o perfil pelo tipo de incidente, pede a permissão de administrador (UAC no Windows), coleta, mostra o veredito e abre o relatório no navegador. Sem terminal interativo (agendador, GPO), `triagem` sem argumentos continua mostrando a ajuda.

- Exportação: `triagem exportar` grava a linha do tempo e os achados de uma coleta em `timesketch.jsonl` (Timesketch), `ecs.ndjson` e `ecs_bulk.ndjson` (Elastic Common Schema 8.11, para Elasticsearch, OpenSearch e Wazuh), `linha_do_tempo_l2t.csv` (formato `l2tcsv` do log2timeline) e `bodyfile.txt` (para o `mactime`; no Windows, gerado da `$MFT`). O workflow novo `interoperabilidade.yml` importa a exportação num Timesketch, num Elasticsearch com o modelo do ECS em modo estrito e num OpenSearch (docs/EXPORTACAO.md).
- Relatório técnico em PDF: a análise grava `relatorio_tecnico.pdf`, organizado pelas fases do NIST SP 800-86 (coleta, exame, análise e relato), com integridade, assinatura e carimbo do pacote, achados com evidência e técnica do ATT&CK, cronologia dos eventos em destaque, alcance e limites, e o SHA-256 de cada artefato em anexo. O gerador de PDF é próprio (`internal/pdf`), sem dependência nova, e o mesmo resultado gera o mesmo arquivo.
- Build reproduzível: o mesmo commit gera binários idênticos, byte a byte, em qualquer máquina e pasta. A CI compila duas vezes em pastas diferentes, no Linux e no Windows, e compara.
- SBOM CycloneDX 1.5 (`triagem-forense.cdx.json`) em cada release, lido dos próprios binários, com as regras Sigma embutidas.
- `SHA256SUMS` assinado na release (Ed25519 com a chave de release, publicada em `docs/chave_release_publica.pem`, e carimbo do tempo), conferido com `triagem verificar -chave-publica ... SHA256SUMS`. O `verificar` passa a aceitar arquivo avulso assinado (docs/RELEASE.md).
- Documentação de produto: início rápido em 5 minutos (docs/INICIO_RAPIDO.md), playbooks por cenário (docs/PLAYBOOKS.md) e README em inglês (README.en.md).

### Alterado

- Cron no Linux: a análise deixa de olhar só o texto da linha do agendamento. A coleta passa a registrar cada arquivo que os crontabs executam (`persistencia/cron_alvos.jsonl`: data, SHA-256 e, nos scripts, o conteúdo), e há dois achados novos: cron que executa arquivo de `/tmp`, `/var/tmp` ou `/dev/shm`, e script chamado pelo cron que contém comando malicioso (shell reverso, minerador, download executado no shell). Antes, um cron que chamava um script de nome inocente passava em branco. Cenário L14 no laboratório.

- Identidade visual própria no relatório HTML, no consolidado e no rascunho da ANPD: papel e tinta, títulos em serifa, rótulos e dados em fonte de largura fixa, a régua de escala das fotos periciais e a marca de três barras (a ordem de volatilidade). Continua leve: um arquivo só, fontes do sistema, sem imagem, biblioteca, sombra ou animação; as seções com tabelas longas só são desenhadas quando chegam à tela.

### Corrigido

- Leitor de `$MFT`: arquivo apagado junto com a pasta saía sem caminho (`?/nome`). Quando o registro da pasta apagada ainda existe, o caminho é reconstruído (o NTFS soma 1 à sequência ao liberar o registro; os filhos apontam para a anterior). Achado na conferência com o MFTECmd, em 83 arquivos temporários apagados durante a coleta.

- Leitor de `$MFT`: arquivos com `$ATTRIBUTE_LIST` tinham o nome longo e o conteúdo em registros de extensão e apareciam com o nome curto (8.3) na árvore de diretórios. O leitor passa a ler também datas e tamanho, conferidos com o MFTECmd.

## [0.5.0] - 2026-12-10

### Adicionado

- Perfis de coleta por cenário, além de `rapido` e `completo`: `volateis`, `ransomware`, `vazamento`, `conta-comprometida` e `servidor-web`. Cada um escolhe os artefatos pelo tipo de incidente e leva ao manifesto, à cadeia de custódia e ao relatório as perguntas a que se propõe responder. Novo comando `triagem perfis`; a equipe pode criar perfis próprios na pasta de `-definicoes` (docs/PERFIS.md).
- Pacote cifrado: `coletar -cifrar <chave pública>` grava o pacote como `.zip.age` (formato age, X25519) e apaga as cópias em claro; `triagem decifrar` abre com a chave privada e confere o hash registrado na coleta; `triagem chaves -cifragem` gera o par. O pacote também abre com a ferramenta `age`. Nova dependência: `filippo.io/age` (BSD-3).
- Guia de disparo em massa por Ansible, PsExec, GPO e Intune (docs/DISPARO.md), com o playbook `lab/disparo/triagem.yml`, testado na CI.
- Consolidação: `triagem consolidar` analisa as coletas de várias máquinas e gera `consolidado.html` e `consolidado.json` com as máquinas por ordem de risco, os itens raros (presentes em uma só máquina entre as do mesmo sistema, desconsiderando nome da máquina, SIDs e GUIDs) e os indicadores de comprometimento por máquina, além do relatório individual de cada uma.
- A análise deixa de apontar o próprio coletor (reconhecido pelo SHA-256 do manifesto) como executável em pasta temporária, o que acontecia na coleta remota.
- Coleta remota: `triagem remoto` dispara a coleta em várias máquinas em paralelo, por SSH (Linux, com `known_hosts` e `sudo` opcional) e WinRM sobre HTTPS (Windows, NTLM ou Basic, com validação do certificado ou da impressão). Leva o binário, confere o SHA-256 dele na máquina, traz o pacote conferindo o hash e apaga a pasta temporária mesmo quando a coleta falha. Quem disparou vai para o manifesto e a cadeia de custódia; o disparo fica em `remoto_<data>.json`.
- Compilar passa a exigir Go 1.26 (por causa do `golang.org/x/crypto` atual, usado no SSH).
- Envio do pacote: `coletar -enviar <destino>` e `triagem enviar` mandam o pacote por HTTPS para uma URL pré-assinada (S3, MinIO, Azure Blob, GCS) ou para uma pasta de rede, com novas tentativas quando a rede cai, conferência do que chegou (Content-MD5 e ETag; releitura com SHA-256 na pasta) e recibo em `.envio.json`. A assinatura da URL não é gravada nem exibida.
- Artefatos `arquivos.web` (arquivos das pastas de sites, com data e hash) e `logs.iis`, no perfil completo, e achado "scripts alterados na pasta do site nos últimos 7 dias".
- Laboratório: cenários W15 e L13 (script na pasta do site); o `laboratorio.yml` coleta com cada perfil por cenário e falha se um cenário prometido pelo perfil não aparecer.

## [0.4.0] - 2026-12-10

Fase 2 do plano: análise profunda.

### Adicionado

- Leitor próprio de EVTX (BinXML), sem depender do Windows: a análise de coletas do Windows roda também no Linux. Recupera eventos de logs "sujos" além do cabeçalho.
- Motor Sigma com 2.080 regras do SigmaHQ embutidas (Detection Rule License 1.1). Em `analisar`, `-sigma <pasta>` soma regras da equipe e `-sem-sigma` desliga. Cada detecção traz autor e caminho da regra.
- Leitor de Prefetch do XP ao Windows 11, inclusive o formato comprimido (MAM, LZXPRESS Huffman).
- Leitor de hives do registro que aplica os logs de transação (.LOG1/.LOG2): Shimcache, Amcache, UserAssist, BAM, serviços, pontos de autoexecução e dispositivos USB.
- Relatório: tabela "Programas executados" (Prefetch, Amcache, Shimcache, BAM, UserAssist), dispositivos USB, nota de risco de 0 a 100 com a conta explicada e linha do tempo interativa (histograma clicável, filtro por fonte, até 20 mil eventos). Novo `execucoes.csv`.
- Novos achados no Windows: ferramenta de ataque executada, execução a partir de pasta suspeita, IFEO, SilentProcessExit, AppInit_DLLs, pacote LSA não padrão e ServiceDll fora do sistema.
- Comando `interpretar`, que lê `.evtx`, `.pf` e hives avulsos e escreve JSON por linha.
- Leitor do diário USN (`$UsnJrnl:$J`, registros V2 a V4) e árvore de diretórios reconstruída pela `$MFT`: criações, exclusões e renomeações de programas e scripts entram na linha do tempo com o caminho completo. Novo `usn.csv` e novo achado "programa executado e depois apagado".
- Leitores de atalhos `.lnk` e de Jump Lists (automáticas e personalizadas): tabela "Arquivos e pastas abertos pelos usuários" no relatório, com unidade removível ou de rede, e novo `arquivos_recentes.csv`. Os atalhos da pasta Recent e as Jump Lists passaram ao perfil padrão (`arquivos.recentes`), lidos do NTFS em modo bruto.
- Leitor próprio de SQLite, só leitura, que aplica o arquivo `-wal`. Histórico e downloads de Chrome, Edge, Brave e Firefox no perfil completo (`navegadores.historico`), no Windows e no Linux: tabela de downloads no relatório (URL, arquivo gravado, tamanho, SHA-256), visitas e downloads na linha do tempo, novo `navegacao.csv` e achados de programa baixado, download sinalizado pelo navegador e programa baixado e executado.
- Linux: leitor de wtmp/btmp/utmp (`contas.wtmp`, `contas.btmp`) e do log do auditd; logins, falhas e comandos suspeitos na linha do tempo; novos `sessoes.csv` e `auditd_execucoes.csv`; achado de comando suspeito registrado pelo auditd.
- Linux: coletor nativo `bodyfile`, que grava datas (inclusive a de criação), dono e permissões dos arquivos de sistema no formato do Sleuth Kit, para o `mactime` (`arquivos.bodyfile`; `arquivos.bodyfile_usuarios` no perfil completo).
- Linux: inventário do Docker (contêineres, `docker inspect`, imagens, redes e volumes) e achados de contêiner com a raiz da máquina montada, em modo privilegiado ou com acesso ao soquete do Docker.
- `interpretar` lê também `$UsnJrnl:$J`, `.lnk`, Jump Lists, bancos SQLite, wtmp/btmp e `audit.log`.
- Laboratório: cenários W12 a W14 e L10 a L12; `conferencia.yml` compara também com MFTECmd, LECmd e JLECmd; `laboratorio.yml` abre o bodyfile no `mactime` e compara o auditd com o `ausearch`.
- Workflow `conferencia.yml`: compara Prefetch, Shimcache, Amcache e EVTX com PECmd, AppCompatCacheParser, AmcacheParser e EvtxECmd na mesma máquina.
- Perfil completo do Windows exporta também os logs de BITS, CodeIntegrity, Firewall e AppLocker.

- NTUSER.DAT, UsrClass.dat e Amcache.hve (com os logs) são lidos do NTFS em modo bruto já no perfil padrão, sem cópia de sombra. O hive SYSTEM também passou ao perfil padrão.

## [0.3.0] - 2026-12-10

Fase 1 do plano: base sólida.

### Adicionado

- Definições de artefatos em YAML (`definicoes/`), embutidas no binário. A equipe pode acrescentar, substituir ou desativar artefatos sem recompilar, com `-definicoes <pasta>` em `coletar` e `listar`.
- Comando `definicoes`, para exportar as definições embutidas (`-exportar`) e validar as da equipe (`-validar`).
- Arquivos de definição usados, com SHA-256, registrados no manifesto e no registro de custódia.
- `-max-total` limita o tamanho da coleta inteira; `max_arquivo_mb` limita um artefato específico. Cortes ficam registrados no manifesto.
- `-silencioso`, para disparo por GPO, Intune ou agendador.
- Leitor NTFS em modo bruto com suporte a `$ATTRIBUTE_LIST` (MFT e arquivos muito fragmentados), diretórios grandes, streams nomeados e trechos esparsos. Novo tipo de coleta `ntfs:` nas definições.
- Novos artefatos no perfil completo do Windows: `ntfs.usnjrnl` (`$UsnJrnl:$J`, sem o trecho esparso inicial) e `ntfs.logfile` (`$LogFile`).
- Workflow `memoria.yml`: captura real de RAM com AVML 0.21 e WinPmem 4.0 no GitHub Actions, conferida pelo Volatility 3 e pela presença do identificador do caso na imagem.
- Licença Apache 2.0, `NOTICE`, política de segurança, guia de contribuição e este histórico.

### Corrigido

- A cópia da `$MFT` falhava em volumes com a MFT muito fragmentada (`$ATTRIBUTE_LIST`).
- Leituras do volume bruto agora são sempre alinhadas a 4 KB, exigência do Windows em discos de setor nativo de 4 KB.
- Captura de RAM com o AVML atual (v0.15 em diante, que usa `avml acquire <arquivo>`); antes falhava com "unrecognized subcommand".
- Expansão de `%VAR%` não entra mais em laço quando o valor da variável contém `%`.

### Alterado

- A lista de artefatos saiu do código Go e foi para YAML sem nenhuma mudança no que é coletado; um teste compara a lista com uma referência.
- Primeira dependência externa: `gopkg.in/yaml.v3`.

## [0.2.0] - 2026-12-09

### Adicionado

- Relatório HTML de triagem com achados, técnicas MITRE ATT&CK, linha do tempo e comparação com linha de base (`-base`).
- Rascunho de comunicado de incidente à ANPD (Resolução CD/ANPD nº 15/2024).
- Assinatura Ed25519 dos pacotes e carimbo do tempo RFC 3161; ICP-Brasil documentada.
- Captura de RAM com AVML ou WinPmem (`-memoria`), `$MFT` em modo bruto e arquivos bloqueados via cópia de sombra.
- IOCs e YARA no comando `analisar`.
- Guias para equipes sem analista forense, de análise e de assinatura.
- Laboratório com 20 cenários de ataque simulados (11 Windows, 9 Linux) rodando no GitHub Actions.

## [0.1.0] - 2026-12-09

### Adicionado

- Coleta por ordem de volatilidade em Windows e Linux, perfis `rapido` e `completo`.
- Manifesto com SHA-256 por arquivo, `SHA256SUMS`, registro de cadeia de custódia e pacote `.zip` com hash.
- Comandos `coletar`, `verificar` e `listar`.

[Não publicado]: https://github.com/DanielDz21/triagem-forense/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/DanielDz21/triagem-forense/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/DanielDz21/triagem-forense/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/DanielDz21/triagem-forense/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/DanielDz21/triagem-forense/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/DanielDz21/triagem-forense/releases/tag/v0.1.0
