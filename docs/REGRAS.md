# Regras de achado da equipe

A análise já traz regras próprias, 2.080 regras Sigma, IOC e YARA. Quando a
equipe quer detectar algo que é só dela (um agendamento que não está na lista
aprovada, um programa proibido, uma conta que não deveria existir), escreve uma
regra em YAML, sem mexer no código.

```sh
pentefino regras -validar minhas-regras/                    # confere as regras
pentefino regras -validar minhas-regras/ -testar coleta.zip # mostra o que achariam
pentefino analisar -regras minhas-regras/ coleta.zip        # entram no relatório
pentefino coletar  -regras minhas-regras/ -caso ... -responsavel ...
```

As regras rodam sobre o **pacote da coleta**, nunca sobre a máquina. Os
achados aparecem no relatório com as regras da ferramenta, entram na nota de
risco e na história do incidente, e trazem a indicação "Regra da equipe".

## Formato

Cada arquivo `.yaml` da pasta tem a chave `regras`:

```yaml
regras:
  - id: equipe.rclone_no_cron        # 3 a 80 caracteres: a-z, 0-9, ponto, hífen, sublinhado
    titulo: 'Rclone agendado'
    severidade: alta                 # info | baixa | media | alta | critica
    tecnica: T1567                   # opcional: técnica do MITRE ATT&CK
    categoria: exfiltracao           # opcional: persistencia, execucao, rede, contas, evasao...
    so: linux                        # opcional: windows | linux; vazio vale para os dois
    onde: 'arquivos/etc/cron.d/*'    # arquivo(s) do pacote; aceita lista
    formato: linhas                  # linhas (padrão) | csv | jsonl
    quando:
      todas:                         # todas precisam valer
        - { campo: linha, regex: '\brclone\b' }
      qualquer:                      # e, se houver, ao menos uma destas
        - { campo: linha, contem: 's3:' }
        - { campo: linha, contem: 'mega:' }
    exceto:                          # se alguma valer, o registro é descartado
      - { campo: linha, contem: 'backup-oficial' }
    explicacao: 'O que isso significa, para quem vai ler o relatório.'
    recomendacao: 'O que fazer.'
```

| Campo | Obrigatório | Observação |
|---|---|---|
| `id` | sim | Único na pasta. Os prefixos `lnx.`, `win.`, `sigma.`, `ioc.`, `base.`, `nav.`, `yara.` e `web.` são da ferramenta; use `equipe.` |
| `titulo`, `explicacao`, `recomendacao` | sim | Vão para o relatório como estão |
| `severidade` | sim | Entra na nota de risco como a de qualquer achado |
| `onde` | sim | Caminho dentro do pacote, com `*` e `?` por nível de pasta. Veja os caminhos com `unzip -l coleta.zip` ou no `manifesto.json` |
| `formato` | não | Como ler o arquivo: `linhas`, `csv` (com cabeçalho) ou `jsonl` (um objeto JSON por linha) |
| `quando` | sim | Ao menos uma condição em `todas` ou `qualquer` |
| `exceto`, `tecnica`, `categoria`, `so` | não | |

Um campo com nome errado é erro, não é ignorado. Uma regra inválida invalida a
pasta inteira: a análise para e diz qual regra e por quê.

## Condições

Cada condição compara um campo do registro com exatamente um operador:

| Operador | Vale quando |
|---|---|
| `contem: texto` | o campo contém o texto, sem diferenciar maiúsculas |
| `igual: texto` | o campo é igual ao texto, sem diferenciar maiúsculas e sem espaços nas pontas |
| `regex: 'expressão'` | a expressão regular casa. Sintaxe RE2 (a do Go), que não trava com entrada maliciosa; não tem referência para trás nem olhar à frente. Use `(?i)` para ignorar maiúsculas |
| `ausente: true` | o campo não existe ou está vazio |

O que é "campo" depende do formato:

| Formato | Campos |
|---|---|
| `linhas` | só `linha`: a linha inteira. Linhas vazias são puladas; comentários não (filtre com `regex`, se precisar) |
| `csv` | o nome de cada coluna do cabeçalho, e `linha` (todas as colunas como `coluna=valor`) |
| `jsonl` | cada chave do objeto; chaves aninhadas viram `a.b.c`; listas e números viram texto JSON. `linha` é a linha original |

## O que sai

Cada regra gera **no máximo um achado** por coleta, com as 10 primeiras
ocorrências como evidência e a contagem no título. Assim uma regra ampla demais
não enche o relatório.

## Exemplos

[exemplos/regras/equipe.yaml](exemplos/regras/equipe.yaml) tem uma regra de
cada formato, e é exercitado pelos testes e pelo laboratório:

- agendamento do cron que a equipe não reconhece (`linhas`);
- script chamado pelo cron com permissão de escrita para qualquer usuário
  (`jsonl`, sobre `persistencia/cron_alvos.jsonl`);
- processo de root rodando a partir de pasta de usuário (`csv`, sobre
  `processos/processos_proc.csv`).

## Limites

- O próprio coletor aparece na coleta (lista de processos, pasta de saída).
  Regra sobre processos precisa de um `exceto` para ele, como no exemplo; a
  ferramenta não faz esse desconto sozinha nas regras da equipe.
- Uma regra olha um registro por vez: não correlaciona duas linhas nem dois
  arquivos, e não conta ocorrências ("mais de 10 falhas de login"). Para logs
  de eventos do Windows com correlação, use regras Sigma (`-sigma`).
- Não lê formatos binários (EVTX, registro, Prefetch): só os arquivos de texto
  do pacote e os CSV e JSONL que a própria coleta e a análise produzem.
- A regra da equipe não passa pelo laboratório da ferramenta. Teste-a com
  `-testar` contra uma coleta de máquina limpa antes de confiar no silêncio
  dela, e contra uma coleta com o caso que ela deve pegar.
