#!/usr/bin/env python3
"""Instala (na primeira vez) e sobe a máquina Windows de laboratório, espera o
aviso do preparar.ps1 pela serial e copia a memória.

Roda dentro do contêiner de lab/memoria/windows (chamado por gerar.sh). Usa
/iso/windows.iso e /trabalho (disco.qcow2, que fica para as próximas vezes).
RESPOSTA escolhe o arquivo de resposta da instalação: autounattend.xml
(Windows Server) ou autounattend_cliente.xml (Windows 10 e 11).
Grava em /saida: ram.bruta (memória física a partir do endereço 0) e
referencia.txt (o que o Windows informou no mesmo instante).
"""
import json, os, shutil, socket, subprocess, sys, time

MEM_MB = int(os.environ.get("MEM_MB", "2048"))
RESPOSTA = os.environ.get("RESPOSTA", "autounattend.xml")
# LIMPA: a máquina é instalada sem o roteiro do logon (nenhum PowerShell do
# laboratório roda nela) e a memória não é copiada. É a máquina "limpa" do
# roteiro do laboratório, usada por lab/vm/rodar.sh com TECLAS=1.
LIMPA = bool(os.environ.get("LIMPA"))
PRONTA = "INSTALACAO-CONCLUIDA" if LIMPA else "PRONTO-PARA-COPIAR-A-MEMORIA"
DISCO_GB = os.environ.get("DISCO_GB", "24")
disco, console = "/trabalho/disco.qcow2", "/trabalho/console.txt"
instalar = not os.path.exists(disco)
if instalar:
    subprocess.check_call(["qemu-img", "create", "-q", "-f", "qcow2", disco, DISCO_GB + "G"])
    os.makedirs("/tmp/resposta", exist_ok=True)  # o instalador só lê o arquivo com este nome
    resposta = open("/lab/" + RESPOSTA, encoding="utf-8").read()
    if LIMPA:
        ini, fim = resposta.index("<CommandLine>"), resposta.index("</CommandLine>")
        resposta = resposta[:ini] + "<CommandLine>cmd /c echo INSTALACAO-CONCLUIDA &gt; COM1" + resposta[fim:]
    open("/tmp/resposta/autounattend.xml", "w", encoding="utf-8").write(resposta)
    shutil.copy("/lab/preparar.ps1", "/tmp/resposta/preparar.ps1")
    subprocess.check_call(["genisoimage", "-quiet", "-J", "-r", "-V", "RESPOSTA", "-o", "/tmp/resposta.iso",
                           "/tmp/resposta/autounattend.xml", "/tmp/resposta/preparar.ps1"])
if os.path.exists(console):
    os.remove(console)
args = ["qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-m", str(MEM_MB), "-smp", "2", "-display", "none", "-vga", "std",
        "-nic", "none", "-rtc", "base=localtime", "-drive", "file=%s,format=qcow2,if=ide,index=0" % disco,
        "-serial", "file:" + console, "-monitor", "none", "-qmp", "unix:/tmp/qmp.sock,server,nowait"]
if instalar:
    args += ["-drive", "file=/iso/windows.iso,media=cdrom,if=ide,index=2,readonly=on",
             "-drive", "file=/tmp/resposta.iso,media=cdrom,if=ide,index=3,readonly=on"]
vm = subprocess.Popen(args)

def conectar():
    s = socket.socket(socket.AF_UNIX)
    s.connect("/tmp/qmp.sock")
    f = s.makefile("rw")
    f.readline()
    def qmp(cmd, **a):
        f.write(json.dumps({"execute": cmd, "arguments": a}) + "\n"); f.flush()
        while True:
            r = json.loads(f.readline())
            if "return" in r or "error" in r:
                return r
    qmp("qmp_capabilities")
    return qmp

try:
    time.sleep(2)
    qmp = conectar()
    limite = time.time() + (90 if instalar else 15) * 60
    proxima_foto = 0
    while True:
        if vm.poll() is not None:
            sys.exit("a máquina virtual terminou antes da hora")
        texto = open(console, errors="replace").read() if os.path.exists(console) else ""
        if PRONTA in texto:
            break
        if time.time() > proxima_foto:  # a tela, para acompanhar a instalação
            qmp("screendump", filename="/saida/tela.ppm")
            proxima_foto = time.time() + 30
        if time.time() > limite:
            sys.exit("a máquina não ficou pronta a tempo; veja /saida/tela.ppm")
        time.sleep(2)
    if LIMPA:
        time.sleep(90)  # deixa o primeiro logon terminar antes de desligar
        qmp("system_powerdown")
        for _ in range(180):
            if vm.poll() is not None:
                break
            time.sleep(1)
        print("máquina limpa instalada")
        sys.exit(0)
    qmp("stop")  # a memória não muda durante a cópia
    # Com 3,5 GB ou mais, o QEMU põe só 3 GB abaixo dos 4 GB de endereço e o
    # resto acima; a cópia vai até o fim da memória, com o intervalo no meio
    # (que não é memória) incluído, para a posição no arquivo ser o endereço.
    fim = MEM_MB << 20
    if fim >= 0xE0000000:
        fim = (4 << 30) + fim - 0xC0000000
    r = qmp("pmemsave", val=0, size=fim, filename="/saida/ram.bruta")
    if "error" in r:
        sys.exit("pmemsave: %s" % r)
    open("/saida/referencia.txt", "w").write(texto)
    qmp("cont")
    qmp("system_powerdown")  # desliga com calma, para o disco servir de novo
    for _ in range(90):
        if vm.poll() is not None:
            break
        time.sleep(1)
finally:
    if vm.poll() is None:
        vm.kill()
print("memória de %d MB copiada (%s)" % (MEM_MB, "instalação nova" if instalar else "disco já instalado"))
