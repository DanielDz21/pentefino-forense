# Análise automática: como funciona

`triagem analisar` (e o próprio `coletar`, ao final) lê uma coleta e gera, numa pasta `<coleta>_analise/` **fora** do pacote de evidência:

| Arquivo | Conteúdo |
|---|---|
| `relatorio.html` | Relatório autossuficiente (abre offline): conclusão, achados por severidade, o que mudou desde a linha de base, linha do tempo e dados da coleta |
| `achados.json` | Os mesmos achados em formato estruturado, para integrar a SIEM ou planilhas |
| `linha_do_tempo.csv` | Todos os eventos com horário em UTC (abre no Excel ou no Timeline Explorer) |
| `mudancas_linha_de_base.csv` | Itens novos e removidos em relação à linha de base (quando `-base` é usado) |
| `comunicado_anpd_rascunho.md` / `.html` | Rascunho da comunicação de incidente à ANPD |

```bash
triagem analisar [-base BASE.zip] [-ioc iocs.txt] [-yara regras.yar] [-saida pasta] COLETA.zip
```

## Achados

Cada achado tem severidade (crítica, alta, média, baixa ou info), técnica do MITRE ATT&CK, explicação em linguagem simples, recomendação e as evidências exatas (arquivo da coleta e trecho). As regras cobrem, entre outros:

**Windows**: linhas de comando maliciosas (PowerShell codificado, download por script, LOLBins como mshta, regsvr32, rundll32 e certutil, Mimikatz, dump do LSASS, apagamento de cópias de sombra); processos em pastas de usuário ou temporárias; documento do Office abrindo interpretador; programas suspeitos com conexão externa ou porta de escuta; chaves Run, Winlogon e BootExecute; serviços e tarefas com binários fora do sistema; assinaturas WMI; exclusões e desativação do Defender; executáveis em pastas temporárias; eventos de log apagado (1102), contas criadas (4720), inclusão em grupos (4732), serviços instalados (7045), força bruta (4625) e scripts PowerShell suspeitos (4104).

**Linux**: processos com executável apagado ou rodando da memória (memfd); processos em /tmp e /dev/shm; disfarce de thread do kernel; shell reverso; ld.so.preload; contas com UID 0; cron, systemd e arquivos de shell com comandos maliciosos; comandos suspeitos nos históricos; SUID fora do sistema; força bruta de SSH e **força bruta seguida de login bem-sucedido**.

**Comuns**: indicadores de comprometimento (hashes MD5, SHA-1 ou SHA-256, IPs e domínios) e regras YARA.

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

`-yara regras.yar` executa o `yara` instalado na estação do analista sobre os arquivos copiados na coleta (incluindo a memória, se houver). O binário não é embutido para manter o triagem sem dependências.

## Limites

A análise é heurística e serve à **triagem**: priorizar o que olhar primeiro. Ela pode ter falsos positivos (software legítimo com comportamento incomum) e falsos negativos (técnicas que não têm regra). As conclusões finais exigem a revisão de um analista.
