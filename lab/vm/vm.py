#!/usr/bin/env python3
"""Sobe uma máquina Windows já instalada, com a pasta /entrada como CD e um
volume FAT32 de nome SAIDA, espera a tarefa terminar e copia o volume para
/saida. Roda dentro do contêiner de lab/vm (chamado por rodar.sh).

A tarefa é o tarefa.ps1 do CD, que o roteiro do logon da máquina executa
(lab/memoria/windows/preparar.ps1 avisa pela serial: TAREFA-CONCLUIDA).
"""
import json, os, socket, subprocess, sys, time

MEM_MB = int(os.environ.get("MEM_MB") or 2048)
SAIDA_MB = int(os.environ.get("SAIDA_MB") or 6000)
MINUTOS = int(os.environ.get("MINUTOS") or 60)
DESCARTAR = bool(os.environ.get("DESCARTAR"))
TECLAS = os.environ.get("TECLAS") or ""
REDE = os.environ.get("REDE") or ""
# SAIDA_LENTA: liga o volume de saída num controlador USB 1.1 (cerca de 1 MB/s),
# para medir a coleta num destino lento de propósito.
SAIDA_LENTA = bool(os.environ.get("SAIDA_LENTA"))
# MEMORIA: quando a tarefa avisa MEMORIA-PRONTA pela serial, a máquina é
# parada e a memória física copiada para /saida/ram.bruta, com o que a tarefa
# escreveu até ali em /saida/referencia.txt (tarefas/memoria.cmd).
MEMORIA = bool(os.environ.get("MEMORIA"))
disco, console, volume = "/trabalho/disco.qcow2", "/tmp/console.txt", "/tmp/saida.img"
if not os.path.exists(disco):
    sys.exit("não há disco instalado em /trabalho: rode antes lab/memoria/windows/gerar.sh")

subprocess.check_call(["genisoimage", "-quiet", "-J", "-joliet-long", "-r", "-iso-level", "3", "-V", "ENTRADA", "-o", "/tmp/entrada.iso", "/entrada"])
subprocess.check_call(["truncate", "-s", "%dM" % SAIDA_MB, volume])
subprocess.check_call(["mkfs.vfat", "-F", "32", "-n", "SAIDA", volume], stdout=subprocess.DEVNULL)

args = ["qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-m", str(MEM_MB), "-smp", "2", "-display", "none", "-vga", "std",
        "-nic", "user,restrict=on,model=e1000" if REDE == "isolada" else "none", "-rtc", "base=localtime",
        "-drive", "file=%s,format=qcow2,if=ide,index=0%s" % (disco, ",snapshot=on" if DESCARTAR else ""),
        "-drive", "file=/tmp/entrada.iso,media=cdrom,if=ide,index=2,readonly=on",
        # volume de saída em USB 3 (xHCI): o "-usb" sozinho dá um controlador USB 1.1, que segura a
        # gravação no volume de saída em cerca de 1 MB/s e distorce qualquer medida
        "-drive", "if=none,id=saida,file=%s,format=raw" % volume]
args += ["-usb", "-device", "usb-storage,drive=saida,removable=on"] if SAIDA_LENTA else [
        "-device", "qemu-xhci,id=xhci", "-device", "usb-storage,bus=xhci.0,drive=saida,removable=on"]
args += [
        "-serial", "file:" + console, "-monitor", "none", "-qmp", "unix:/tmp/qmp.sock,server,nowait"]
# snapshot=on só no disco do sistema: com "-snapshot" o volume de saída
# também seria descartado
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

# teclado americano: o que cada letra do comando pede
SIMPLES = {" ": "spc", "-": "minus", "\\": "backslash", ".": "dot", "/": "slash", ";": "semicolon", "=": "equal", ",": "comma"}
COM_SHIFT = {":": "semicolon", "%": "5", "(": "9", ")": "0", "_": "minus", "&": "7", '"': "apostrophe"}

def teclar(qmp, *teclas):
    qmp("send-key", keys=[{"type": "qcode", "data": k} for k in teclas])
    time.sleep(0.08)

def digitar(qmp, texto):
    for c in texto:
        if c in COM_SHIFT:
            teclar(qmp, "shift", COM_SHIFT[c])
        elif c.isupper():
            teclar(qmp, "shift", c.lower())
        else:
            teclar(qmp, SIMPLES.get(c, c))

def ler_console():
    return open(console, errors="replace").read() if os.path.exists(console) else ""

codigo = 0
try:
    time.sleep(2)
    qmp = conectar()
    limite = time.time() + MINUTOS * 60
    proxima_foto, teclou, tentativas = 0, False, 0
    proxima_tecla = time.time() + 100  # tempo de o Windows subir e abrir a área de trabalho
    while True:
        if vm.poll() is not None:
            sys.exit("a máquina virtual terminou antes da hora")
        texto = ler_console()
        if "TAREFA-CONCLUIDA" in texto:
            break
        if MEMORIA and "MEMORIA-PRONTA" in texto:
            qmp("stop")  # a memória não muda durante a cópia
            # Com 3,5 GB ou mais, o QEMU põe só 3 GB abaixo dos 4 GB de endereço
            # e o resto acima; a cópia inclui o intervalo do meio, para a
            # posição no arquivo ser o endereço físico.
            fim = MEM_MB << 20
            if fim >= 0xE0000000:
                fim = (4 << 30) + fim - 0xC0000000
            r = qmp("pmemsave", val=0, size=fim, filename="/saida/ram.bruta")
            if "error" in r:
                sys.exit("pmemsave: %s" % r)
            # a referência é o que a tarefa escreveu: o que veio antes dela
            # (roteiro do logon de uma máquina de lab/memoria/windows) fica de fora
            open("/saida/referencia.txt", "w").write(texto[max(texto.rfind("TAREFA-INICIO"), 0):])
            qmp("cont")
            print("memória de %d MB copiada" % MEM_MB)
            break
        if TECLAS == "gancho" and not teclou and "PRONTO-PARA-COPIAR-A-MEMORIA" in texto:
            # o roteiro antigo do logon já rodou: a área de trabalho está de pé
            teclar(qmp, "meta_l", "r")
            time.sleep(3)
            digitar(qmp, 'cmd /c for %d in (d e f g) do if exist %d:\\gancho.ps1 powershell -ep bypass -file %d:\\gancho.ps1')
            teclar(qmp, "ret")
            teclou = True
        if TECLAS == "1" and "TAREFA-INICIO" not in texto and time.time() > proxima_tecla and tentativas < 6:
            # máquina limpa, sem roteiro de logon: a tarefa (tarefa.cmd do CD)
            # é chamada pela caixa Executar, até ela avisar que começou
            teclar(qmp, "esc")
            teclar(qmp, "meta_l", "r")
            time.sleep(3)
            digitar(qmp, 'cmd /c for %d in (d e f g) do if exist %d:\\tarefa.cmd %d:\\tarefa.cmd')
            teclar(qmp, "ret")
            tentativas += 1
            proxima_tecla = time.time() + 60
        if TECLAS == "core" and "TAREFA-INICIO" not in texto and time.time() > proxima_tecla and tentativas < 6:
            # Windows Server sem área de trabalho: a tela é o menu do sconfig.
            # A opção 15 sai para o PowerShell, onde a tarefa é chamada.
            digitar(qmp, "15")
            teclar(qmp, "ret")
            time.sleep(5)
            digitar(qmp, 'cmd /c "for %d in (d e f g) do if exist %d:\\tarefa.cmd %d:\\tarefa.cmd"')
            teclar(qmp, "ret")
            tentativas += 1
            proxima_tecla = time.time() + 90
        if time.time() > proxima_foto:
            qmp("screendump", filename="/saida/tela.ppm")
            proxima_foto = time.time() + 30
        if time.time() > limite:
            codigo = 1
            print("a tarefa não terminou em %d minutos; veja tela.ppm e console.txt" % MINUTOS)
            break
        time.sleep(2)
    qmp("screendump", filename="/saida/tela.ppm")
    qmp("system_powerdown")  # desliga com calma: o volume de saída fecha direito
    for _ in range(180):
        if vm.poll() is not None:
            break
        time.sleep(1)
finally:
    if vm.poll() is None:
        vm.kill()
        vm.wait()
open("/saida/console.txt", "w").write(ler_console())
r = subprocess.run(["mcopy", "-s", "-n", "-Q", "-i", volume, "::", "/saida/"], capture_output=True, text=True)
if r.returncode != 0:
    print("cópia do volume de saída:", r.stderr.strip() or "volume vazio")
print("tarefa %s; disco %s" % ("concluída" if codigo == 0 else "NÃO concluída", "descartado" if DESCARTAR else "mantido"))
sys.exit(codigo)
