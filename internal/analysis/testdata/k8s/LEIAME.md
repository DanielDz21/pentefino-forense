# Dados de teste do nó Kubernetes

Tudo aqui saiu de uma coleta de verdade (`pentefino coletar -perfil completo`)
feita dentro do nó de um cluster de laboratório criado na máquina de
desenvolvimento em 16/12/2026: `kind` v0.33.0, imagem `kindest/node:v1.37.0`
(Kubernetes 1.37.0, containerd), um nó, com o log de auditoria do servidor da
API ligado. O cluster, os cenários e a coleta se refazem com os roteiros de
`lab/conteineres/k8s` (ver lab/ROTEIRO.md). Não há dado de terceiros: os nomes,
endereços e identificadores são os do cluster descartável, que já foi apagado.
Os arquivos de configuração são gerados pelo kubeadm e pelo kind (Apache 2.0).

| Arquivo | O que é |
|---|---|
| `crictl_inspect.json` | Saída de `crictl inspect` de três contêineres (um objeto por linha): `kube-proxy` (do sistema, privilegiado), `site` (nginx comum) e `ferramenta` (cenário K1: privilegiado, com os processos e a raiz do nó) |
| `audit.log` | Recorte do log de auditoria depois dos cenários K1 a K7: todos os eventos que as regras olham (criação de pod, execução em pod, vínculos de papel, segredos, pedidos negados) e um em cada sessenta dos demais |
| `etcd.yaml` | Manifesto de pod estático de um componente do plano de controle, como o kubeadm grava |
| `pentefino-lab-estatico.yaml` | Manifesto plantado pelo cenário K4 |
| `kubelet_padrao.yaml` | `/var/lib/kubelet/config.yaml` como o kubeadm grava |
| `kubelet_aberto.yaml` | O mesmo arquivo depois do cenário K8 (acesso anônimo e `AlwaysAllow`) |

Nenhum arquivo traz chave, certificado ou token: a política de auditoria do
laboratório (`lab/conteineres/k8s/auditoria.yaml`) não grava o corpo de segredos
nem de pedidos de token.
