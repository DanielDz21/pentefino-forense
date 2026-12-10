# Logs de auditoria de teste

| Arquivo | Origem | Licença |
|---|---|---|
| `exemplo.log` | Escrito para este projeto no formato do auditd 3.x (registros `SYSCALL`, `EXECVE`, `CWD`, `PATH`, `PROCTITLE`, `USER_LOGIN`, `USER_AUTH`), com os casos que costumam quebrar interpretadores: argumento e `proctitle` em hexadecimal, argumento partido (`a2[0]`, `a2[1]`), campos dentro de `msg='...'` e o sufixo do formato `enriched` | Apache 2.0 (deste projeto) |
| `gemini_intrusion.log` | `Linux/Logs/GeminiIntrusion/audit.log` do [DFIR Artifact Museum](https://github.com/AndrewRathbun/DFIRArtifactMuseum). É um log sintético (o LEIAME de lá explica que foi gerado por um modelo de linguagem), usado aqui só como entrada de terceiros | MIT |

Os dois arquivos são sintéticos. A conferência com a ferramenta de referência
(`ausearch`, do pacote auditd) é feita no laboratório, com o log real da
máquina: ver o cenário L12 em `lab/`.
