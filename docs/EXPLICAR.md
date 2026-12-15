# Explicação por modelo de linguagem (`pentefino explicar`)

`pentefino explicar` é opcional. Ele pede a um modelo de linguagem um texto em
linguagem comum sobre os achados de uma análise e grava o resultado em
`parecer.md`, marcado como texto gerado. Não cria achado, não muda a nota de
risco e não entra no relatório nem no PDF: é um apoio para quem precisa contar
a um gestor o que os indícios sugerem.

```sh
pentefino analisar pacote.zip                  # gera a pasta da análise
pentefino explicar pacote_analise              # modelo local (Ollama), nada sai da máquina
pentefino explicar -so-mostrar pacote_analise  # só grava o que seria enviado
```

## O que o modelo recebe

Só um resumo de texto, montado a partir de `achados.json`: nível e nota de
risco, a conclusão da ferramenta, as etapas do ataque com indício e, para cada
indício de severidade média ou maior, data, severidade, etapa, técnica do
ATT&CK, título, o que a regra significa e, se pedido, um trecho curto da
evidência. Cabem até 80 indícios; o que sobrar é dito no resumo e no parecer.

Nenhum arquivo da coleta é enviado. O comando nem abre o pacote: lê a pasta da
análise.

O texto exato fica em `parecer_enviado.txt`, na pasta da análise, antes de
qualquer envio. Com `-so-mostrar` o comando para aí.

## Apelidos

Antes de sair do programa, o resumo passa por uma troca:

| O que é | Vira | Observação |
|---|---|---|
| Nome da máquina | `MAQUINA_1` | Do `host.json` e do nome do pacote; nomes vistos em `\\servidor\...` e em endereços também |
| Usuário | `USUARIO_1` | Aprendido das pastas pessoais (`/home/x`, `C:\Users\x`), de campos de registro (`TargetUserName=`, `acct=`), de frases como "Conta criada: x" e de comandos (`useradd`, `net user`) |
| Endereço IP | `IP_INTERNO_1`, `IP_EXTERNO_1` | A distinção fica porque muda a leitura; `127.0.0.1` e `0.0.0.0` ficam como estão |
| Domínio, e-mail, URL | `DOMINIO_1`, `EMAIL_1` | Da URL ficam o esquema e a porta; o caminho vira `/…` e usuário e senha são descartados |
| Caminho de arquivo | `/usr/local/bin/ARQ_1.sh` | Fica a parte que existe em qualquer instalação (`/tmp`, `C:\Windows\System32`, `AppData\Local\Temp`) e a extensão; o resto vira apelido. Programas das pastas do sistema (`/usr/bin/curl`, `cmd.exe`) ficam com o nome |
| Hash, SID, endereço MAC | `HASH_1`, `SID_1`, `MAC_1` | |
| Senha, token, chave em `nome=valor` | `[segredo omitido]` | Não entra na tabela de volta |
| Termos da equipe | `TERMO_1` | O que for passado em `-ocultar` ou `-ocultar-arquivo` (nome da empresa, de sistemas internos) |

O mesmo valor recebe sempre o mesmo apelido, para o modelo poder ligar um
indício a outro. A tabela de volta fica em `parecer_apelidos.json`, com
permissão só para o dono, e não é enviada. Quando a resposta chega, os apelidos
são trocados de volta pelos nomes reais, na sua máquina: o `parecer.md` fala em
`srv-web01`, não em `MAQUINA_1`.

Depois da troca há uma conferência: se algum valor da tabela ainda aparecer no
texto, o comando para com erro e nada é enviado.

### O que a troca não pega

A troca reconhece padrões. Texto livre fora deles passa:

- nome de programa sem caminho (`atualizador.exe` num título) e nome de
  serviço, tarefa agendada ou chave de registro;
- nome de pessoa ou de empresa escrito por extenso num trecho de evidência;
- senha passada como argumento solto de um comando, fora do formato
  `nome=valor` e do `net user`.

Por isso: use `-ocultar` para os nomes da sua organização, leia o
`parecer_enviado.txt` antes de mandar para fora, e note que, para fora da
máquina, os trechos de evidência não vão por padrão.

## Para onde vai

| Opção | Destino | Trechos de evidência |
|---|---|---|
| (padrão) | Ollama nesta máquina, `http://127.0.0.1:11434` | Vão, com apelidos (`-sem-trechos` tira) |
| `-ollama http://outro:11434` | Ollama em outra máquina | Não vão (`-com-trechos` põe); pede confirmação |
| `-externo` | API da Anthropic | Não vão (`-com-trechos` põe); pede confirmação |

Com o Ollama, o modelo é o de `-modelo` ou, sem ele, o primeiro instalado. Com
`-externo`, o padrão é `claude-opus-5-5`, a chave vem da variável de ambiente
`ANTHROPIC_API_KEY` (nunca de opção de linha de comando) e o pedido liga o
modelo de reserva da própria API para o caso de recusa por política.

Quando o resumo vai sair da máquina, o comando avisa, aponta o arquivo com o
que vai ser enviado e só continua se você digitar `enviar` (ou passar `-sim`,
para uso em script).

## O que sai

| Arquivo | Conteúdo |
|---|---|
| `parecer.md` | O texto do modelo, com um aviso no topo: gerado automaticamente, por qual modelo, quando, a partir de quantos indícios, e que não é conclusão pericial |
| `parecer_enviado.txt` | Exatamente o que o modelo recebeu: as instruções fixas e o resumo com apelidos |
| `parecer_apelidos.json` | Tabela de volta (apelido para valor real). Não sai da máquina; trate como dado sensível |

Um exemplo real, feito com um modelo local sobre a análise da demonstração,
está em [exemplos/demonstracao/saida/analise](exemplos/demonstracao/saida/analise)
(`parecer.md`, `parecer_enviado.txt`, `parecer_apelidos.json`).

## Cuidados e limites

- **É texto gerado.** O modelo pode errar, exagerar ou inventar uma ligação
  entre indícios. As instruções pedem que fale em indício e use só o resumo,
  mas isso é pedido, não garantia. Confira cada frase no relatório antes de
  repetir. O parecer não substitui o relatório nem o laudo.
- **O resumo traz texto de uma máquina possivelmente comprometida.** Um
  invasor pode ter escrito, num nome de arquivo ou numa linha de comando, algo
  pensado para enganar o modelo. As instruções mandam tratar o resumo como
  dado, e a resposta só vira um arquivo de texto: nada do que o modelo escreve
  é executado.
- **Nunca roda na coleta** e não é chamado por `analisar`, pela central nem
  pelo assistente. Só quando alguém pede.
- **Sem incidente, sem parecer.** Se a análise não tem achado de severidade
  média ou maior, o comando avisa e não chama modelo nenhum.
- **A qualidade depende do modelo.** Um modelo local pequeno escreve pior e
  segue menos as instruções.
- **Com `-externo`, vale a política de dados do provedor** para o resumo
  enviado. A decisão de enviar é de quem responde pelo incidente.
- Sem dependência nova: a conversa com o Ollama e com a API é feita por HTTP,
  com a biblioteca padrão.

Não conferido até aqui: a API da Anthropic de verdade (só contra servidor de
teste, com as respostas de sucesso, recusa, limite, sobrecarga e conta sem o
modelo de reserva) e modelos locais além do que foi usado no exemplo.
