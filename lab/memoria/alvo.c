// Processo de teste para a leitura da memória: faz o que a análise procura.
//   alvo rwx      mapeia uma região anônima com leitura, escrita e execução
//   alvo dormir   só fica parado
// Compilado estático e posto no initramfs por lab/memoria/gerar.sh.
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int main(int argc, char **argv) {
  if (argc > 1 && strcmp(argv[1], "rwx") == 0) {
    unsigned char *p = mmap(0, 8192, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 1;
    memset(p, 0x90, 8192); // toca as páginas para existirem na memória
  }
  for (;;) pause();
}
