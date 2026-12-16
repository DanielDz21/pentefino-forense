// Módulo de kernel de teste para a leitura da memória. Não faz nada além de
// existir. Com o parâmetro "esconder=1" tira a si mesmo da lista de módulos,
// como faz um rootkit simples: some do /proc/modules e do lsmod, mas continua
// carregado. Só para a máquina virtual de lab/memoria; não carregue em
// máquina de verdade (o módulo escondido não pode mais ser descarregado).
#include <linux/init.h>
#include <linux/list.h>
#include <linux/module.h>

static int esconder;
module_param(esconder, int, 0444);

static int __init pentefino_lab_inicio(void) {
  if (esconder) list_del_init(&THIS_MODULE->list);
  return 0;
}
static void __exit pentefino_lab_fim(void) {}

module_init(pentefino_lab_inicio);
module_exit(pentefino_lab_fim);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Modulo de teste do laboratorio de memoria do Pente-fino Forense");
