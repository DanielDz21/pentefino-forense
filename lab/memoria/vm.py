#!/usr/bin/env python3
"""Sobe a máquina virtual de teste, espera o aviso do init e copia a memória.

Roda dentro do contêiner de lab/memoria (chamado por gerar.sh). Grava em /saida:
ram.bruta (memória física, do endereço 0 em diante), ref.tar (o que o init
gravou no disco de saída: BTF, kallsyms, processos e mapas de referência).
"""
import json, os, socket, subprocess, sys, time

MEM_MB = int(os.environ.get("MEM_MB", "256"))
saida = "/saida"
kernel = sorted(f for f in os.listdir("/boot") if f.startswith("vmlinuz-"))[-1]
if os.environ.get("NUCLEO"):
    kernel = "vmlinuz-" + os.environ["NUCLEO"]
args = ["qemu-system-x86_64", "-m", str(MEM_MB), "-smp", "1", "-nographic", "-no-reboot",
        "-kernel", "/boot/" + kernel, "-initrd", "/tmp/initramfs.cpio.gz",
        "-append", "console=ttyS0 quiet " + os.environ.get("KERNEL_ARGS", ""),
        "-serial", "file:/tmp/console.txt",
        "-drive", "file=/tmp/ref.img,format=raw,if=" + os.environ.get("DISCO", "virtio"),
        "-monitor", "none", "-qmp", "unix:/tmp/qmp.sock,server,nowait"]
# sem /dev/kvm o processador é emulado; "max" inclui a paginação de 5 níveis
args += ["-enable-kvm", "-cpu", "host"] if os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.W_OK) else ["-cpu", "max"]
with open("/tmp/ref.img", "wb") as d:
    d.truncate(64 << 20)
vm = subprocess.Popen(args)
try:
    limite = time.time() + 600
    while True:
        if vm.poll() is not None:
            sys.exit("a máquina virtual terminou antes da hora")
        if time.time() > limite:
            sys.exit("a máquina virtual não ficou pronta em 10 minutos:\n" + open("/tmp/console.txt", errors="replace").read()[-3000:])
        console = open("/tmp/console.txt", errors="replace").read() if os.path.exists("/tmp/console.txt") else ""
        if "SEM-DISCO-DE-SAIDA" in console:
            sys.exit("o kernel não reconheceu o disco de saída: tente DISCO=ide")
        if "PRONTO-PARA-COPIAR-A-MEMORIA" in console:
            break
        time.sleep(1)
    s = socket.socket(socket.AF_UNIX)
    s.connect("/tmp/qmp.sock")
    f = s.makefile("rw")
    def qmp(cmd, **a):
        f.write(json.dumps({"execute": cmd, "arguments": a}) + "\n"); f.flush()
        while True:
            r = json.loads(f.readline())
            if "return" in r or "error" in r:
                return r
    f.readline()
    qmp("qmp_capabilities")
    qmp("stop")  # a memória não muda durante a cópia
    r = qmp("pmemsave", val=0, size=MEM_MB << 20, filename=saida + "/ram.bruta")
    if "error" in r:
        sys.exit("pmemsave: %s" % r)
finally:
    vm.kill()
os.replace("/tmp/ref.img", saida + "/ref.tar") if os.stat("/tmp/ref.img").st_dev == os.stat(saida).st_dev else open(saida + "/ref.tar", "wb").write(open("/tmp/ref.img", "rb").read())
open(saida + "/kernel.txt", "w").write(kernel + "\n")
print("memória de %d MB copiada do kernel %s" % (MEM_MB, kernel))
