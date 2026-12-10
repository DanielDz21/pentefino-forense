# Histórico de mudanças

O formato segue o [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e as versões seguem o [Versionamento Semântico](https://semver.org/lang/pt-BR/).

## [Não publicado]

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

[Não publicado]: https://github.com/DanielDz21/triagem-forense/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/DanielDz21/triagem-forense/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/DanielDz21/triagem-forense/releases/tag/v0.1.0
