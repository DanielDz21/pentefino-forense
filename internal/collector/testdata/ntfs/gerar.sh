#!/bin/bash
# Gera um volume NTFS de teste com $MFT fragmentada ($ATTRIBUTE_LIST no registro 0),
# diretório grande (index allocation), nomes com espaço e acento, ADS e stream esparso.
set -e
# Uso (root, com ntfs-3g): bash gerar.sh  -> vol.img.gz e esperado.json
cd "$(mktemp -d)"; echo "trabalhando em $PWD"
rm -f vol.img; mkdir -p mnt
truncate -s 32M vol.img
mkntfs -F -f -q -c 4096 -L TESTE vol.img >/dev/null 2>&1
ntfs-3g -o streams_interface=windows vol.img mnt
mkdir mnt/enchimento
i=0; while head -c 4096 /dev/zero > mnt/enchimento/f$i 2>/dev/null; do i=$((i+1)); done
for j in $(seq 0 2 $i); do rm -f mnt/enchimento/f$j; done
mkdir mnt/pequenos
k=0; while echo "registro $k" > mnt/pequenos/p$k 2>/dev/null; do k=$((k+1)); [ $k -ge 7000 ] && break; done
# libera espaço para os arquivos-alvo
for j in $(seq 1 2 $((i/2))); do rm -f mnt/enchimento/f$j; done
mkdir -p "mnt/Windows/System32/config" "mnt/Users/Ana Souza" "mnt/Users/joão/AppData/Local/Microsoft/Windows" "mnt/\$Extend2"
head -c 300000 /dev/urandom > mnt/Windows/System32/config/SYSTEM
head -c 70000 /dev/urandom > "mnt/Users/Ana Souza/NTUSER.DAT"
head -c 50000 /dev/urandom > "mnt/Users/joão/NTUSER.DAT"
head -c 9000 /dev/urandom > "mnt/Users/joão/AppData/Local/Microsoft/Windows/UsrClass.dat"
echo "pequeno e residente" > mnt/Users/residente.txt
echo "conteudo principal" > mnt/Users/diario
printf '[ZoneTransfer]\r\nZoneId=3\r\n' > "mnt/Users/diario:Zone.Identifier"
# stream esparso: 2 MB de buraco seguidos de 12 KB de dados
dd if=/dev/urandom of='mnt/Users/diario:$J' bs=4096 seek=512 count=3 status=none
sync
sha() { sha256sum "$1" | cut -d' ' -f1; }
{
  echo '{'
  echo "  \"\\\\Windows\\\\System32\\\\config\\\\SYSTEM\": \"$(sha mnt/Windows/System32/config/SYSTEM)\","
  echo "  \"\\\\Users\\\\Ana Souza\\\\NTUSER.DAT\": \"$(sha 'mnt/Users/Ana Souza/NTUSER.DAT')\","
  echo "  \"\\\\Users\\\\joão\\\\NTUSER.DAT\": \"$(sha 'mnt/Users/joão/NTUSER.DAT')\","
  echo "  \"\\\\Users\\\\joão\\\\AppData\\\\Local\\\\Microsoft\\\\Windows\\\\UsrClass.dat\": \"$(sha 'mnt/Users/joão/AppData/Local/Microsoft/Windows/UsrClass.dat')\","
  echo "  \"\\\\Users\\\\residente.txt\": \"$(sha mnt/Users/residente.txt)\","
  echo "  \"\\\\Users\\\\diario\": \"$(sha mnt/Users/diario)\","
  echo "  \"\\\\Users\\\\diario:Zone.Identifier\": \"$(sha 'mnt/Users/diario:Zone.Identifier')\","
  echo "  \"\\\\Users\\\\diario:\$J\": \"$(sha 'mnt/Users/diario:$J')\","
  echo "  \"\\\\pequenos\\\\p6543\": \"$(sha mnt/pequenos/p6543)\""
  echo '}'
} > esperado.json
# $J sem o buraco inicial (o que a ferramenta grava ao pular o trecho esparso do início)
tail -c 12288 'mnt/Users/diario:$J' | sha256sum | cut -d' ' -f1 > esperado_J_sem_buraco.txt
umount mnt
ntfscat -i 0 vol.img > mft_ntfscat.bin
ntfsinfo -i 0 vol.img | grep -q 'ATTRIBUTE_LIST' && echo "MFT com ATTRIBUTE_LIST: sim"
gzip -9 -k -f vol.img
ls -la vol.img.gz
