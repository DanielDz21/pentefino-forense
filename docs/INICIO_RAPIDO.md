# Início rápido: da suspeita ao relatório em 5 minutos

Para quem nunca usou a ferramenta. Você vai precisar de um pendrive (ou pasta
de rede) e de uma conta de administrador na máquina suspeita.

> **Antes de tudo:** não desligue, não reinicie e não "limpe" a máquina. O que
> está na memória se perde, e é o que mais ajuda a entender o que aconteceu.

## 1. Baixe o programa (1 minuto, em outra máquina)

Na página de **Releases** do projeto, baixe o arquivo do sistema da máquina
suspeita e grave no pendrive:

| Máquina suspeita | Arquivo |
|---|---|
| Windows | `pentefino_windows_amd64.exe` |
| Linux | `pentefino_linux_amd64` |

Não precisa instalar nada. Para conferir o que baixou, veja
[RELEASE.md](RELEASE.md).

## 2. Rode a coleta (2 minutos, na máquina suspeita)

**O caminho mais simples: duplo clique.** Abra o pendrive e dê dois cliques no
programa. Ele faz quatro perguntas (o que aconteceu, seu nome, o número do
chamado e onde salvar), pede a permissão de administrador, coleta e abre o
relatório no navegador. No Linux, num terminal: `sudo /media/usb/pentefino_linux_amd64`.

Quem prefere a linha de comando usa o `coletar`, abaixo. Troque `INC-2027-001` pelo número do chamado e `Ana Souza` pelo seu nome. Eles
vão para o registro de custódia.

**Windows:** menu Iniciar → digite `powershell` → clique com o botão direito →
*Executar como administrador*. Se o pendrive for a unidade `E:`:

```powershell
E:\pentefino_windows_amd64.exe coletar -caso INC-2027-001 -responsavel "Ana Souza" -saida E:\coletas
```

**Linux:**

```sh
chmod +x /media/usb/pentefino_linux_amd64
sudo /media/usb/pentefino_linux_amd64 coletar -caso INC-2027-001 -responsavel "Ana Souza" -saida /media/usb/coletas
```

Grave sempre no pendrive (`-saida`), não no disco da máquina suspeita.

## 3. Leia a resposta na tela (10 segundos)

As últimas linhas dizem o que a ferramenta concluiu:

```text
pacote: E:\coletas\SRV-WEB01_INC-2027-001_20270115T120000Z.zip
sha256 do pacote: 9f2c41d07a8e6b35c1f04e2a7d9b8c63e5a1f0d2b47c86e93a5d0f1b2c3e4a57
Registre este hash no formulário de cadeia de custódia.

ANÁLISE: Comprometimento provável: isole o equipamento da rede e acione o plano de resposta a incidentes.
achados: 2 crítica, 3 alta, 2 média, 1 baixa, 0 info
  [crítica] Força bruta seguida de login bem-sucedido a partir de 203.0.113.77
  [crítica] Processo com executável apagado: kdevtmpfsi
relatório: E:\coletas\SRV-WEB01_INC-2027-001_20270115T120000Z_analise\relatorio.html
relatório técnico (PDF, para anexar a laudo ou registro do incidente): E:\coletas\..._analise\relatorio_tecnico.pdf
```

**Anote o `sha256 do pacote`** (foto da tela serve). Ele prova depois que o
pacote não foi alterado.

## 4. Abra o relatório (2 minutos, em outra máquina)

Leve o pendrive para outra máquina e abra `relatorio.html`, na pasta que
termina em `_analise`. Abre em qualquer navegador, sem internet. A caixa no
alto traz a conclusão:

| Conclusão | O que fazer agora |
|---|---|
| **Comprometimento provável** | Tire a máquina da rede (cabo e Wi-Fi), sem desligar. Acione quem responde por incidentes. |
| **Atividade suspeita** | Leia os achados de severidade alta: cada um diz o que significa e o que fazer. Na dúvida, trate como comprometimento. |
| **Pontos de atenção** | Não é urgente. Em geral são configurações a corrigir. |
| **Nenhum indício relevante** | Não garante que a máquina está limpa. Se o alerta que motivou a coleta for forte, repita com `-perfil completo`. |

Abaixo da conclusão, cada achado traz a explicação, a evidência (o arquivo do
pacote e o trecho) e a recomendação.

## O que você tem no pendrive

| Arquivo | Para quê |
|---|---|
| `..._Z.zip` e `.zip.sha256` | **A evidência.** Guarde sem abrir nem alterar, em dois lugares. |
| `_analise/relatorio.html` | O relatório para ler agora |
| `_analise/relatorio_tecnico.pdf` | O mesmo conteúdo, em formato para anexar a laudo, chamado ou registro do incidente, com os hashes em anexo |
| `_analise/comunicado_anpd_rascunho.html` | Rascunho para o encarregado de dados, se houver dados pessoais envolvidos |

Para conferir que o pacote não mudou, em qualquer máquina:

```sh
pentefino verificar SRV-WEB01_INC-2027-001_20270115T120000Z.zip
```

## Próximos passos

- Sabe o tipo de incidente? Use o perfil certo: [PLAYBOOKS.md](PLAYBOOKS.md).
- Preparar a equipe antes do incidente (chaves, linha de base, formulário):
  [GUIA_EQUIPES.md](GUIA_EQUIPES.md).
- Várias máquinas de uma vez: [REMOTO.md](REMOTO.md) e [DISPARO.md](DISPARO.md).
- Levar os eventos para o Timesketch ou o Elastic: [EXPORTACAO.md](EXPORTACAO.md).
