# Rascunho: comunicação de incidente de segurança à ANPD

> **Rascunho gerado automaticamente pelo pentefino-forense v1.0.0-dev em 2026-12-17 01:11 UTC.** Ele reúne os fatos técnicos da coleta forense e organiza os campos da comunicação conforme o art. 6º da Resolução CD/ANPD nº 15/2024. **Não envie sem a revisão do encarregado (DPO) e da área jurídica.** A comunicação oficial é feita pelo formulário eletrônico da ANPD. Os campos marcados **[PREENCHER]** dependem de informações do negócio que a coleta não tem.

## Prazos

- **ANPD:** 3 dias úteis contados do conhecimento de que o incidente afetou dados pessoais (art. 6º). Agentes de pequeno porte têm prazo em dobro.
- **Titulares:** 3 dias úteis, em linguagem simples e, quando possível, de forma direta e individual (art. 9º).
- **Complementação:** as informações podem ser complementadas, de forma fundamentada, em até 20 dias úteis após a comunicação.
- **Registro do incidente:** obrigatório mesmo se não houver comunicação, guardado por no mínimo 5 anos (art. 10).

## 1. Identificação

| Campo | Conteúdo |
|---|---|
| Controlador | **[PREENCHER]** |
| Encarregado (nome e contato) | **[PREENCHER]** |
| Operador envolvido, se houver | **[PREENCHER]** |
| Número interno do incidente | INC-2027-001 |

## 2. Datas

| Campo | Conteúdo |
|---|---|
| Data e hora do conhecimento do incidente | **[PREENCHER]** |
| Data provável da ocorrência | A partir de **2026-12-17 01:11 UTC** (indício mais antigo de severidade alta na coleta; confirmar) |
| Coleta de evidências | 2026-12-17 01:11 a 01:11 UTC, por Ana Souza, ferramenta pentefino-forense v1.0.0-dev |
| Motivo de eventual demora na comunicação | **[PREENCHER]** |

## 3. Descrição do incidente

**Sistemas afetados (identificados nesta coleta):** equipamento `srv-web01` (linux/amd64), endereços 172.17.0.3/16. Outros sistemas afetados: **[PREENCHER]**

**Avaliação técnica preliminar:** Comprometimento provável: isole o equipamento da rede e acione o plano de resposta a incidentes.

**Indícios técnicos encontrados (severidade alta ou crítica):**

- Indicador de comprometimento encontrado (ip): 203.0.113.9 (C2 informado pela inteligência de ameaças).
- Script chamado pelo cron contém comando suspeito: /usr/local/bin/pentefino-lab-atualiza.sh (MITRE ATT&CK T1053.003) em 2026-12-17 01:11 UTC.
- Arquivos de inicialização do shell: 2 itens novos desde a linha de base.
- Binário SUID/SGID fora dos diretórios do sistema (MITRE ATT&CK T1548.001).
- Binários SUID/SGID: 1 item novo desde a linha de base.
- Chaves SSH autorizadas: 1 item novo desde a linha de base.
- Entradas de cron: 3 itens novos desde a linha de base.
- Grupos privilegiados: 1 item novo desde a linha de base.

**Causa principal, se identificável:** **[PREENCHER]**

## 4. Dados pessoais e titulares afetados

**Indícios na coleta que podem indicar acesso, roubo de credenciais ou retirada de dados** (exigem confirmação):

- Indicador de comprometimento encontrado (ip): 203.0.113.9 (C2 informado pela inteligência de ameaças)

| Campo | Conteúdo |
|---|---|
| Natureza e categoria dos dados pessoais afetados | **[PREENCHER]** |
| Número de titulares afetados | **[PREENCHER]** |
| Titulares crianças, adolescentes ou idosos | **[PREENCHER]** |
| Total de titulares cujos dados são tratados nas atividades afetadas | **[PREENCHER]** |

**Critérios de risco ou dano relevante (art. 5º).** O incidente deve ser comunicado se puder afetar significativamente interesses e direitos fundamentais dos titulares **e** envolver ao menos um dos itens abaixo:

- [ ] Dados pessoais sensíveis
- [ ] Dados de crianças, adolescentes ou idosos
- [ ] Dados financeiros
- [ ] Dados de autenticação em sistemas
- [ ] Dados protegidos por sigilo legal, judicial ou profissional
- [ ] Dados em larga escala

## 5. Medidas

**Medidas técnicas e de segurança que já protegiam os dados antes do incidente:** **[PREENCHER]**

**Medidas já adotadas:**

- Coleta forense de triagem do equipamento `srv-web01`, com hash SHA-256 de cada evidência e registro de cadeia de custódia (NIST SP 800-86, ISO/IEC 27037). Integridade da coleta verificada: sim.
- **[PREENCHER]**

**Medidas previstas para reverter ou mitigar os efeitos:**

- Trate a máquina como comprometida, isole-a e procure o mesmo indicador nas demais.
- Preserve o script (SHA-256 aeaebd9f3456cf6edc4df4d78732022e610912ae067f66c34732231922f517cd), remova o agendamento e investigue quem criou ou alterou o arquivo.
- Confirme cada item com a equipe responsável pela máquina. O que não tiver explicação deve ser tratado como malicioso.
- Remova o bit SUID (chmod u-s) após preservar o arquivo e analise-o.
- **[PREENCHER]**

## 6. Riscos e possíveis impactos aos titulares

**[PREENCHER]**

## 7. Comunicação aos titulares (art. 9º)

Deve conter: natureza e categoria dos dados, medidas de segurança, riscos e impactos, motivos de eventual demora, medidas de reversão ou mitigação, data do conhecimento e contato para informações. Use linguagem simples.

**[PREENCHER]**

---

Evidências de apoio: pacote `srv-web01_INC-2027-001_20261217T011101Z.zip` (caso INC-2027-001), relatório de triagem e linha do tempo gerados pela mesma análise.
