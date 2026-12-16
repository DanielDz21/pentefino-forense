// Processo de teste para a leitura da memória: faz o que a análise procura.
//   alvo rwx      mapeia uma região anônima com leitura, escrita e execução
//   alvo dormir   só fica parado
//   alvo escuta   abre a porta TCP 127.0.0.1:4444 em escuta, aceita uma
//                 conexão e abre a porta UDP 0.0.0.0:5353
//   alvo conecta  conecta em 127.0.0.1:4444 e fica com a conexão aberta
// Compilado estático e posto no initramfs por lab/memoria/gerar.sh.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

static struct sockaddr_in endereco(const char *ip, int porta) {
  struct sockaddr_in a;
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_port = htons(porta);
  inet_pton(AF_INET, ip, &a.sin_addr);
  return a;
}

int main(int argc, char **argv) {
  if (argc > 1 && strcmp(argv[1], "rwx") == 0) {
    unsigned char *p = mmap(0, 8192, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 1;
    memset(p, 0x90, 8192); // toca as páginas para existirem na memória
    memcpy(p + 64, "PENTEFINO-LAB-MEMORIA-INJETADA", 30); // marca que a regra YARA de teste procura
  }
  if (argc > 1 && strcmp(argv[1], "escuta") == 0) {
    struct sockaddr_in a = endereco("127.0.0.1", 4444), u = endereco("0.0.0.0", 5353);
    int um = 1, s = socket(AF_INET, SOCK_STREAM, 0), d = socket(AF_INET, SOCK_DGRAM, 0);
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &um, sizeof um);
    if (bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 4)) return 1;
    bind(d, (struct sockaddr *)&u, sizeof u);
    accept(s, 0, 0); // a conexão aceita fica aberta
  }
  if (argc > 1 && strcmp(argv[1], "conecta") == 0) {
    struct sockaddr_in a = endereco("127.0.0.1", 4444);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(s, (struct sockaddr *)&a, sizeof a)) return 1;
  }
  for (;;) pause();
}
