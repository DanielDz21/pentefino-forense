# Menos falso positivo: exceções e hashes conhecidos

Em uso real, parte dos achados é coisa legítima do ambiente: o agente de
backup que roda de uma pasta estranha, o script do cron da própria equipe.
Três recursos, todos opcionais, tratam disso sem esconder nada.

```sh
pentefino analisar -excecoes excecoes.yaml -hashes-bons conhecidos/ coleta.zip
pentefino analisar -reputacao virustotal coleta.zip        # só o hash sai da máquina
```

## Exceções da equipe (`-excecoes`)

Um arquivo YAML com o que a equipe já investigou e aceita:

```yaml
excecoes:
  - regra: lnx.persistencia.cron_caminho       # identificador do achado
    quando: { contem: '/opt/backup/roda.sh' }  # qual ocorrência
    maquinas: ['srv-*']                         # opcional
    motivo: 'Backup oficial, chamado 1234'
    autor: 'Ana'
    validade: 2027-06-30                        # opcional, inclusive
```

| Campo | Obrigatório | Observação |
|---|---|---|
| `regra` | sim | O identificador que aparece no relatório e no `achados.json`. Aceita prefixo com `.*` no fim (`sigma.*`), nunca `*` sozinho |
| `quando` | sim | `contem` (texto, sem diferenciar maiúsculas, mínimo de 4 caracteres) ou `regex` (RE2), procurado no título e nas evidências. A exceção vale para uma ocorrência, não para a regra inteira |
| `maquinas` | não | Nomes de máquina, com `*` e `?` |
| `motivo`, `autor` | sim | Vão para o relatório |
| `validade` | não | `AAAA-MM-DD`. Vencida, a exceção deixa de valer e a análise avisa |

O achado aceito **não some**. Ele sai da lista principal, da nota de risco e
da história do incidente, e passa a constar em "Achados aceitos pela equipe" no
relatório, no PDF e no `achados.json` (`achados_aceitos`), com o motivo e quem
decidiu. Exceção que apagasse o achado seria a forma mais fácil de esconder um
ataque.

Não são aceitos por exceção: indicadores de comprometimento (`ioc.*`; corrija
a lista de indicadores) e achados cujo arquivo um serviço de reputação apontou
como malicioso.

```sh
pentefino excecoes -validar excecoes.yaml                     # confere o arquivo
pentefino excecoes -validar excecoes.yaml -testar coleta.zip  # o que aceitaria, e quais não casaram
```

Vale em `analisar`, `coletar` e `consolidar`. Exemplo em
[exemplos/excecoes.yaml](exemplos/excecoes.yaml).

## Hashes conhecidos da equipe (`-hashes-bons`)

Um arquivo, ou uma pasta de arquivos `.txt`, com um SHA-256 por linha (o
formato do `sha256sum` serve; `#` é comentário). Gere a lista a partir da
coleta de uma máquina **sabidamente limpa**, como a imagem padrão:

```sh
pentefino hashes -de coleta-da-imagem-padrao.zip -saida conhecidos/imagem-2027.txt
```

Quando **todos** os arquivos de um achado estão na lista, ele ganha a marca
"arquivo conhecido" e desce **um** nível de severidade. Não some e não desce
abaixo de baixa: arquivo legítimo também é usado em ataque.

Os hashes de um achado são os SHA-256 que aparecem nas evidências dele (e, no
script chamado pelo cron e no processo em pasta temporária, o hash do próprio
arquivo). Achado sem hash não é afetado. Linha que não começa com um SHA-256 é
erro: lista errada não passa calada.

Conhecidos-**ruins** continuam com o `-ioc`, que procura os hashes em toda a
coleta.

## Consulta de reputação (`-reputacao`)

Desligada por padrão. Só em `analisar` e `consolidar`, nunca na coleta.

```sh
export PENTEFINO_VT_CHAVE=...      # VirusTotal (API v3)
pentefino analisar -reputacao virustotal coleta.zip

export PENTEFINO_MB_CHAVE=...      # MalwareBazaar (Auth-Key do abuse.ch)
pentefino analisar -reputacao malwarebazaar coleta.zip
```

- **Só o hash é enviado, nunca o arquivo.** Mesmo assim, a consulta revela ao
  serviço que alguém viu aquele hash; num ataque dirigido, isso pode avisar o
  atacante. Decida caso a caso.
- A chave vem de variável de ambiente, não de argumento (que ficaria no
  histórico e na lista de processos).
- São consultados os hashes dos achados, dos mais graves para os menos, até
  `-reputacao-max` (padrão 50). O que está na lista de conhecidos da equipe
  não é perguntado.
- As respostas ficam em cache (`-reputacao-cache`; padrão na pasta de cache do
  usuário): 7 dias para hash conhecido do serviço, 1 dia para desconhecido.
- No VirusTotal há uma pausa de 16 s entre consultas, que é o ritmo da chave
  gratuita. Arquivo apontado por 5 motores ou mais é tratado como malicioso;
  menos que isso só é anotado.
- No MalwareBazaar, constar no repositório já significa amostra de malware.
- Achado com arquivo malicioso sobe para **crítica** e não pode ser aceito
  por exceção.
- Serviço fora do ar, chave recusada ou cota estourada não derrubam a
  análise: viram aviso no relatório, que também registra quantos hashes foram
  consultados e onde.

## Limites

- "Desconhecido do serviço" não quer dizer limpo: malware feito sob medida
  nunca foi enviado a lugar nenhum.
- A lista de conhecidos é tão boa quanto a máquina de onde saiu. Gerar a lista
  de uma máquina já comprometida rebaixa justamente o que interessa.
- Exceção por `contem` curto ou `regex` larga aceita mais do que devia. Use o
  `-testar` e revise as exceções com validade.
- Os clientes do VirusTotal e do MalwareBazaar são testados contra respostas
  simuladas; a ferramenta não faz consulta real nos testes.
