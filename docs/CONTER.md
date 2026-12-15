# Contenção guiada (`pentefino conter`)

Depois que a coleta de uma máquina está selada, a equipe costuma precisar
segurar o incidente enquanto analisa: tirar a máquina da rede, travar uma
conta, parar um programa. O `pentefino conter` faz essas três coisas de um
jeito que pode ser desfeito e deixa escrito o que fez.

Não é um antivírus nem remove nada: não apaga arquivo, não encerra processo,
não exclui conta. Só segura.

## As regras

1. **Só depois do pacote selado.** O comando exige `-pacote` e confere o
   pacote inteiro (os mesmos hashes do `pentefino verificar`). Recusa pacote
   alterado, pacote de outra máquina e pacote de disco montado. Conter antes
   de coletar muda o que a coleta veria.
2. **Tudo pode ser desfeito.** Antes de aplicar, o comando lê o estado atual
   (a conta estava ativa? o firewall estava ligado?) e guarda. Desfazer devolve
   esse estado, não um padrão.
3. **Mostra antes, pede confirmação depois.** A lista do que vai rodar e de
   como desfazer aparece na tela; só segue quando a pessoa digita `conter`
   (`-sim` dispensa a pergunta, para uso em roteiro).
4. **Não corta o próprio acesso.** Quem chegou por SSH tem o endereço mantido
   sem precisar pedir; isolar sem nenhum endereço mantido é recusado, a não
   ser com `-sem-acesso`; a conta de quem roda o comando, o root, os processos
   do sistema e os da própria sessão são recusados.
5. **Tudo fica registrado.** Cada medida, aplicada ou desfeita, vira uma linha
   em `<pacote>_contencao.jsonl`, ao lado do pacote.

## Uso

```sh
# isolar a máquina, mantendo a estação da equipe
sudo pentefino conter -pacote srv01_INC-2027-001_20270112T090000Z.zip \
     -isolar -manter 10.0.0.50 -operador "Ana Souza" -chave pentefino_chave_privada.pem

# bloquear uma conta e suspender um processo
sudo pentefino conter -pacote <pacote> -bloquear-conta suporte -suspender 4321

# ver o que está ativo
pentefino conter -pacote <pacote> -estado

# desfazer tudo (da medida mais recente para a mais antiga), ou só uma
sudo pentefino conter -pacote <pacote> -desfazer
sudo pentefino conter -pacote <pacote> -desfazer -so 2
```

No Windows é o mesmo comando, numa janela aberta como administrador. O
assistente (duplo clique) mostra o comando pronto ao fim da coleta, com o
caminho do pacote; ele não aplica medida nenhuma sozinho.

| Opção | Papel |
|---|---|
| `-pacote` | Pacote da coleta desta máquina, `.zip` ou pasta. Obrigatório |
| `-isolar`, `-manter ip,ip` | Isola a rede; só os endereços de `-manter` continuam alcançáveis |
| `-sem-acesso` | Com `-isolar`: não mantém endereço nenhum. Só para máquina que vai ser operada pelo console |
| `-bloquear-conta a,b` | Bloqueia contas locais |
| `-suspender pid,pid` | Suspende processos |
| `-desfazer`, `-so id` | Desfaz as medidas ativas, ou só a de um id |
| `-estado` | Lista as medidas registradas e quais estão ativas. Não precisa de administrador |
| `-chave` | Chave privada (`pentefino chaves`) para assinar o registro |
| `-operador` | Nome de quem aplicou, gravado em cada linha |
| `-sim` | Não pede confirmação |

## O que cada medida faz

| Medida | Linux | Windows | Desfazer |
|---|---|---|---|
| Isolar a rede | Tabela `inet pentefino_contencao` do nftables: descarta entrada, saída e passagem, menos a interface `lo` e os endereços mantidos | Liga os três perfis do Firewall e cria duas regras de bloqueio (grupo "Pentefino contencao"), entrada e saída, para todo endereço menos os mantidos | Remove a tabela; no Windows, remove as regras e desliga de novo o perfil que estava desligado |
| Bloquear conta | `usermod -L -e 1`: trava a senha e expira a conta (a expiração também barra login por chave SSH) | `Disable-LocalUser` | Devolve a expiração e o travamento de antes; conta que já estava travada ou desativada continua assim |
| Suspender processo | `SIGSTOP` | `NtSuspendProcess` | `SIGCONT` ou `NtResumeProcess`, só se o número ainda for do mesmo processo (confere o instante de início) |

No Windows a regra de bloqueio vence a de permissão; por isso o isolamento é
um bloqueio de "todo o resto" e não uma permissão para a equipe. As regras que
já existiam não são tocadas.

## O registro

`<pacote>_contencao.jsonl` tem uma linha por medida, e só cresce: desfazer
acrescenta uma linha, não apaga a anterior. Cada linha traz data (UTC), ação,
alvo, máquina, operador, o pacote e o SHA-256 dele, o estado anterior, o que
foi executado, como desfazer, o resultado e o SHA-256 da linha anterior. Linha
alterada, apagada ou fora de ordem quebra esse encadeamento, e o comando se
recusa a ler o arquivo.

Com `-chave`, o arquivo é assinado a cada medida (`_contencao.jsonl.sig`,
Ed25519, a mesma chave da coleta) e confere com
`pentefino verificar -chave-publica chave.pem <pacote>_contencao.jsonl`. Quem
não quer levar a chave privada para a máquina investigada assina depois, na
máquina da equipe, com `pentefino assinar -chave chave.pem
<pacote>_contencao.jsonl`. Sem assinatura, o encadeamento mostra alteração por
descuido, mas não segura quem reescrever o arquivo inteiro.

O registro fica fora do pacote de propósito: o pacote está selado e não muda.

Medida que falha ao ser aplicada também é registrada, como falha, e as
seguintes não rodam.

## Limites

- **Sessões já abertas continuam.** Bloquear a conta impede login novo; não
  derruba quem já está dentro. Para isso, isole a rede ou suspenda o processo
  da sessão.
- **Só contas locais.** Conta de domínio ou de diretório (LDAP, Entra ID) é
  bloqueada no diretório, não daqui.
- **Processo suspenso continua na memória** e volta a rodar se alguém mandar
  `SIGCONT` ou retomar pelo Gerenciador de Tarefas. Programa com vários
  processos precisa de todos os números. Suspender um processo do qual o
  sistema depende pode travar a máquina: o comando só recusa os casos óbvios.
- **O isolamento vale para a pilha de rede do sistema.** Quem já é
  administrador na máquina pode remover a regra; contêiner com rede própria e
  máquina virtual em ponte têm de ser vistos à parte. No Linux é preciso o
  `nft`; não há alternativa com `iptables`. Outras ferramentas de firewall
  (firewalld, ufw) continuam funcionando, porque a tabela é separada, mas
  quem limpar todas as regras (`nft flush ruleset`) desfaz o isolamento.
- **A regra não sobrevive a uma reinicialização no Linux** (o nftables em
  memória se perde); no Windows as regras do Firewall persistem. Se a máquina
  reiniciar, confira com `-estado` e com `nft list table inet
  pentefino_contencao`.
- **Política de grupo** que force o Firewall do Windows desligado ou as
  regras locais ignoradas anula o isolamento.
- **Coleta depois da contenção** mostra a máquina já contida. Se precisar
  coletar de novo, anote isso no caso.
- macOS não é atendido.

## Como foi provado

| Onde | O quê |
|---|---|
| `go test ./internal/contencao` | Plano, recusas, registro, encadeamento, assinatura e desfazer, com uma máquina simulada, para Linux e Windows |
| `lab/contencao/isolar_linux.sh` | Linux de verdade, num espaço de rede separado: a equipe continua alcançando a máquina e o outro endereço deixa de alcançar, nos dois sentidos; processo suspenso e retomado; desfazer devolve a rede |
| `lab/contencao/conta_linux.sh` | Contêiner sem rede: conta travada e expirada, e de volta com a expiração original; conta que já estava travada continua travada |
| `lab/vm/tarefas/contencao.cmd` | Windows em máquina virtual: regras de bloqueio, perfis do Firewall, conta local, processo suspenso, e o desfazer de cada um |

Os resultados e o que ficou sem prova estão em [lab/ROTEIRO.md](../lab/ROTEIRO.md).
