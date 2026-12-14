# Guia de triagem para equipes sem analista forense

Este guia é para equipes de TI pequenas e médias, que não têm especialista em forense mas precisam responder bem a um incidente. Ele diz **o que fazer, em que ordem e por quê**, usando o Pente-fino Forense e seguindo as boas práticas da NIST SP 800-86, da NIST SP 800-61 e da ISO/IEC 27037.

> Regra de ouro: **colete antes de limpar.** Reiniciar, passar o antivírus ou formatar destrói justamente o que mostra como o ataque aconteceu e se dados foram acessados.

## Antes do incidente (30 minutos, uma vez)

1. **Prepare o kit de resposta**: um pendrive de 64 GB ou mais com o executável do Pente-fino Forense para Windows e Linux (da página de [Releases](../../../releases)), este guia impresso e um formulário de cadeia de custódia em branco.
2. **Gere a chave da equipe**: `pentefino chaves -saida chaves/`. Guarde a chave privada em local seguro e anote a impressão digital. Veja [ASSINATURA.md](ASSINATURA.md).
3. **Faça linhas de base** das máquinas críticas (servidores, controladores de domínio, estações da diretoria e do financeiro), com a máquina saudável:
   ```
   pentefino coletar -caso BASE-<nome> -responsavel "<seu nome>" -perfil completo -saida <pasta segura>
   ```
   Repita a cada grande mudança (atualização de sistema, instalação de software). Na hora do incidente, o relatório vai mostrar **só o que mudou**.
4. **Combine quem decide**: quem pode mandar isolar uma máquina, quem fala com a diretoria e quem é o encarregado de dados (DPO) para a LGPD.

## Durante o incidente: os 6 passos

### 1. Não desligue, não reinicie, não limpe
Se possível, deixe a máquina ligada. Se ela estiver causando dano ativo (por exemplo, criptografando arquivos), **desconecte o cabo de rede ou desative o Wi-Fi**, mas mantenha-a ligada.

### 2. Anote o básico
No formulário de custódia: data e hora (com fuso), quem identificou o problema, o que foi observado, nome da máquina e local.

### 3. Se suspeitar de malware em memória, capture a RAM primeiro
Coloque o [WinPmem](https://github.com/Velocidex/WinPmem) (Windows) ou o [AVML](https://github.com/microsoft/avml) (Linux) no pendrive, ao lado do triagem, e use `-memoria auto`. A captura ocupa o tamanho da RAM da máquina.

### 4. Rode a coleta
Abra o PowerShell **como administrador** (Windows) ou use `sudo` (Linux) e grave **no pendrive**:

```powershell
E:\pentefino_windows_amd64.exe coletar -caso INC-2027-001 -responsavel "Seu Nome" -perfil rapido -saida E:\coletas -base E:\bases\BASE-SRV01.zip
```

- Use `-perfil rapido` para decidir rápido (minutos) e `-perfil completo` quando o incidente estiver confirmado.
- Ao final, **anote no formulário o hash SHA-256 do pacote** exibido na tela.

### 5. Leia o relatório
Abra `..._analise/relatorio.html` em qualquer navegador (funciona sem internet). A primeira caixa traz a conclusão:

| Conclusão | O que fazer |
|---|---|
| **Comprometimento provável** (vermelho) | Isole a máquina da rede, preserve o pacote e acione o plano de resposta. Verifique as outras máquinas com os mesmos indicadores. |
| **Atividade suspeita** (laranja) | Leia os achados de severidade alta. Cada um explica o que significa e o que fazer. Na dúvida, trate como comprometimento. |
| **Pontos de atenção** (amarelo) | Revise com calma; geralmente são configurações a corrigir. |
| **Nenhum indício relevante** | Não garante que está limpo. Se o alerta original for forte, faça a coleta completa e peça apoio especializado. |

### 6. Preserve e comunique
- Assine o pacote (`pentefino assinar`) e guarde `.zip`, `.sha256`, `.sig` e `.tsr` em dois lugares.
- Se houver chance de **dados pessoais** envolvidos, entregue ao encarregado o arquivo `comunicado_anpd_rascunho.html`. O prazo para comunicar a ANPD é de **3 dias úteis** a partir do conhecimento de que dados pessoais foram afetados (Resolução CD/ANPD nº 15/2024).

## Depois do incidente

- **Erradicação**: remova as persistências apontadas (serviços, tarefas, chaves Run, cron, contas). Na dúvida, reinstale o sistema a partir de mídia confiável.
- **Recuperação**: troque as senhas das contas envolvidas, a começar pelas administrativas. Restaure dados de backup anterior ao comprometimento (use a linha do tempo para saber a data).
- **Lições aprendidas**: registre o incidente (a LGPD exige registro por no mínimo 5 anos, mesmo dos não comunicados) e atualize as linhas de base.

## O que NÃO fazer

| Não faça | Por quê |
|---|---|
| Reiniciar ou desligar "para ver se resolve" | Apaga processos, conexões e a memória: as provas mais voláteis |
| Passar antivírus antes da coleta | O antivírus apaga ou move os arquivos que seriam evidência |
| Gravar a coleta no próprio disco da máquina | Pode sobrescrever arquivos apagados que ainda poderiam ser recuperados |
| Navegar pela máquina abrindo pastas e arquivos | Altera datas de acesso e pode executar o malware |
| Conversar sobre o incidente por e-mail da conta comprometida | O invasor pode estar lendo |

## Mapa para as normas

| Passo | NIST SP 800-61 (fase) | NIST SP 800-86 | ISO/IEC 27037 |
|---|---|---|---|
| Kit e linhas de base | Preparação | Preparação para a coleta | Preparação |
| Passos 1 a 4 | Detecção e análise | Coleta (ordem de volatilidade) | Identificação, coleta e aquisição |
| Passo 5 | Detecção e análise | Exame e análise | n/a |
| Passo 6 | Contenção | Relato | Preservação e cadeia de custódia |
| Depois | Erradicação, recuperação e lições aprendidas | Relato | n/a |
