"""Confere se uma imagem de memória contém um texto (ASCII e UTF-16LE).

Uso: python procurar_na_ram.py <imagem> <texto>

Serve para provar que a captura é da RAM viva da máquina: o identificador do
caso, passado na linha de comando do triagem, só existe na memória do próprio
processo de coleta. Sai com código 0 se encontrar.
"""
import mmap
import sys

caminho, texto = sys.argv[1], sys.argv[2]
alvos = {"ASCII": texto.encode("ascii"), "UTF-16LE": texto.encode("utf-16-le")}
with open(caminho, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
    achou = False
    for nome, padrao in alvos.items():
        pos = m.find(padrao)
        if pos >= 0:
            print(f"{nome}: '{texto}' encontrado no deslocamento {pos:#x}")
            achou = True
        else:
            print(f"{nome}: '{texto}' não encontrado")
sys.exit(0 if achou else 1)
