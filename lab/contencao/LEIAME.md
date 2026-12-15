# Prova da contenção

Roteiros que provam o `pentefino conter` de verdade, sem risco para a máquina
de desenvolvimento. Os resultados ficam em [../ROTEIRO.md](../ROTEIRO.md).

| Roteiro | Onde roda | O que prova |
|---|---|---|
| `isolar_linux.sh <binário> <pasta vazia>` | Na própria máquina, num espaço de rede e de usuário separado (`unshare`), sem root. Precisa de `ip`, `nft` e `ping` | Isolamento: a equipe continua alcançando a máquina e o outro endereço não, nos dois sentidos; `-sem-acesso`; processo suspenso e retomado; recusas; desfazer |
| `conta_linux.sh` | Num contêiner sem rede (o comando está no início do arquivo) | Conta travada e expirada; desfazer devolve a expiração original; conta que já estava travada continua travada; root e conta inexistente recusados |
| `../vm/tarefas/contencao.cmd` | Windows em máquina virtual (`lab/vm`) | Regras de bloqueio do Firewall, perfis, conta local e processo, e o desfazer de cada um |

A rede da máquina de desenvolvimento não é tocada: o `isolar_linux.sh` cria
um par de interfaces virtuais dentro do espaço separado, e tudo some quando o
roteiro termina.
