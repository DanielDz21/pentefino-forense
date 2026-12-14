# Política de segurança

O Pente-fino Forense roda com privilégio administrativo em máquinas possivelmente comprometidas e produz evidência que pode ir parar num processo. Uma falha nele afeta a investigação, por isso relatos de segurança são tratados com prioridade.

## Versões cobertas

Só a versão mais recente publicada em [Releases](https://github.com/DanielDz21/pentefino-forense/releases) recebe correções de segurança.

## Como relatar

**Não abra issue pública** para vulnerabilidades. Use o relato privado do GitHub: aba **Security** do repositório, botão **Report a vulnerability**.

Inclua, se possível:

- versão (`pentefino versao`) e sistema operacional;
- passos para reproduzir;
- impacto esperado (execução de código, adulteração de evidência sem detecção, vazamento de dados da coleta etc.).

A resposta inicial vem em até 7 dias. Depois da correção, o relato é creditado no [CHANGELOG](CHANGELOG.md), se você quiser.

## O que interessa especialmente

- Qualquer forma de alterar um pacote de evidência sem que `pentefino verificar` acuse.
- Execução de binário fora dos diretórios confiáveis, ou influência do `PATH` e de variáveis de ambiente da máquina investigada.
- Escrita fora da pasta da coleta (travessia de caminho em saídas, nomes de arquivo copiados ou definições externas).
- Falhas nos leitores de formatos binários (NTFS, e futuramente EVTX, registro e Prefetch) que causem travamento ou leitura errada com arquivos malformados.

## Fora do escopo

- Definições de artefatos externas (`-definicoes`) executam os comandos que a equipe escrever. Proteger essa pasta é responsabilidade de quem a mantém; o SHA-256 de cada arquivo usado fica no manifesto.
- Rootkits de kernel que escondem processos de coletores em modo usuário. É uma limitação de toda coleta *live*, descrita no README.
