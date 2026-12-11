#!/usr/bin/env python3
"""Mostra os atributos de um arquivo na $MFT: o registro base e os de extensão.

Serve para decidir uma divergência entre o nosso leitor e uma ferramenta de
referência olhando o dado bruto, em vez de confiar em um dos dois.

Uso: python lab/despejar_mft.py <arquivo $MFT> <nome do arquivo> [...]
"""
import struct
import sys

TAM = 1024
TIPOS = {0x10: "$STANDARD_INFORMATION", 0x20: "$ATTRIBUTE_LIST", 0x30: "$FILE_NAME", 0x40: "$OBJECT_ID",
         0x50: "$SECURITY_DESCRIPTOR", 0x60: "$VOLUME_NAME", 0x70: "$VOLUME_INFORMATION", 0x80: "$DATA",
         0x90: "$INDEX_ROOT", 0xA0: "$INDEX_ALLOCATION", 0xB0: "$BITMAP", 0xC0: "$REPARSE_POINT",
         0xD0: "$EA_INFORMATION", 0xE0: "$EA", 0x100: "$LOGGED_UTILITY_STREAM"}


def corrigir(reg):
    """Desfaz a marca de atualização (fixup) no fim de cada setor."""
    reg = bytearray(reg)
    pos, n = struct.unpack_from("<HH", reg, 4)
    if pos + 2 * n > len(reg) or n < 1:
        return bytes(reg)
    for i in range(1, n):
        fim = i * 512
        if fim <= len(reg):
            reg[fim - 2:fim] = reg[pos + 2 * i:pos + 2 * i + 2]
    return bytes(reg)


def atributos(reg):
    off = struct.unpack_from("<H", reg, 0x14)[0]
    while off + 16 <= len(reg):
        tipo, tam = struct.unpack_from("<II", reg, off)
        if tipo == 0xFFFFFFFF or tam < 16 or off + tam > len(reg):
            return
        yield reg[off:off + tam]
        off += tam


def nome_do_atributo(a):
    n, o = a[9], struct.unpack_from("<H", a, 10)[0]
    return a[o:o + 2 * n].decode("utf-16-le", "replace") if n else ""


def descrever(num, reg):
    seq, _, _, flags = struct.unpack_from("<HHHH", reg, 0x10)
    base = struct.unpack_from("<Q", reg, 0x20)[0]
    print(f"registro {num}  seq {seq}  em uso {bool(flags & 1)}  pasta {bool(flags & 2)}  "
          f"base {base & 0xFFFFFFFFFFFF}-{base >> 48}" + ("  (registro base)" if base == 0 else "  (extensão)"))
    for a in atributos(reg):
        tipo = struct.unpack_from("<I", a, 0)[0]
        rot = TIPOS.get(tipo, hex(tipo))
        nome = nome_do_atributo(a)
        ident = struct.unpack_from("<H", a, 14)[0]
        marcas = struct.unpack_from("<H", a, 12)[0]
        if a[8] == 0:
            tam_v, off_v = struct.unpack_from("<IH", a, 0x10)
            print(f"  {rot:<24} nome {nome!r:<22} id {ident:<3} residente, {tam_v} bytes")
            v = a[off_v:off_v + tam_v]
            if tipo == 0x30 and len(v) >= 66:
                aloc, real = struct.unpack_from("<QQ", v, 40)
                fn = v[66:66 + 2 * v[64]].decode("utf-16-le", "replace")
                print(f"      nome {fn!r} (espaço de nomes {v[65]}), tamanho no $FILE_NAME: real {real}, alocado {aloc}")
            if tipo == 0x20:
                p = 0
                while p + 26 <= len(v):
                    t, tl, nl, no, vcn, ref, aid = struct.unpack_from("<IHBBQQH", v, p)
                    if tl < 26:
                        break
                    an = v[p + no:p + no + 2 * nl].decode("utf-16-le", "replace")
                    print(f"      lista: {TIPOS.get(t, hex(t)):<24} nome {an!r:<22} VCN inicial {vcn:<8} "
                          f"no registro {ref & 0xFFFFFFFFFFFF}-{ref >> 48}  id {aid}")
                    p += tl
        else:
            vi, vf = struct.unpack_from("<QQ", a, 0x10)
            aloc, real, ini = struct.unpack_from("<QQQ", a, 0x28)
            print(f"  {rot:<24} nome {nome!r:<22} id {ident:<3} não residente, VCN {vi} a {vf}, marcas {marcas:#06x}, "
                  f"alocado {aloc}, real {real}, inicializado {ini}" + ("" if vi == 0 else "  (tamanhos só valem no trecho de VCN 0)"))


class Bruto:
    """Tamanho do conteúdo de um arquivo lido direto da $MFT, juntando as extensões."""

    def __init__(self, caminho):
        self.caminho, self.extensoes = caminho, None

    def _indexar(self):
        self.extensoes = {}
        with open(self.caminho, "rb") as f:
            num = 0
            while True:
                bloco = f.read(TAM * 4096)
                if not bloco:
                    break
                for i in range(0, len(bloco) - TAM + 1, TAM):
                    if bloco[i:i + 4] == b"FILE":
                        base = struct.unpack_from("<Q", bloco, i + 0x20)[0] & 0xFFFFFFFFFFFF
                        if base:
                            self.extensoes.setdefault(base, []).append(num)
                    num += 1

    def tamanho(self, entrada):
        """Tamanho real do fluxo $DATA sem nome, ou None se não houver."""
        if self.extensoes is None:
            self._indexar()
        with open(self.caminho, "rb") as f:
            for r in [entrada] + self.extensoes.get(entrada, []):
                f.seek(r * TAM)
                reg = corrigir(f.read(TAM))
                if reg[:4] != b"FILE":
                    continue
                for a in atributos(reg):
                    if struct.unpack_from("<I", a, 0)[0] != 0x80 or a[9] != 0:
                        continue
                    if a[8] == 0:
                        return struct.unpack_from("<I", a, 0x10)[0]
                    if struct.unpack_from("<Q", a, 0x10)[0] == 0:
                        return struct.unpack_from("<Q", a, 0x30)[0]
        return None


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    alvos = [n.encode("utf-16-le") for n in sys.argv[2:]]
    achados, extensoes = [], {}
    with open(sys.argv[1], "rb") as f:
        num = 0
        while True:
            bloco = f.read(TAM * 4096)
            if not bloco:
                break
            for i in range(0, len(bloco) - TAM + 1, TAM):
                reg = bloco[i:i + TAM]
                if reg[:4] == b"FILE":
                    base = struct.unpack_from("<Q", reg, 0x20)[0] & 0xFFFFFFFFFFFF
                    if base:
                        extensoes.setdefault(base, []).append(num)
                    elif any(a in reg for a in alvos):
                        achados.append(num)
                num += 1
        if not achados:
            print("nenhum registro base com esse nome")
        for n in achados:
            print("=" * 100)
            for r in [n] + extensoes.get(n, []):
                f.seek(r * TAM)
                descrever(r, corrigir(f.read(TAM)))


if __name__ == "__main__":
    main()
