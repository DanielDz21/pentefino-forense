@echo off
rem Tarefa do comparativo dentro da máquina virtual limpa (lab/vm/rodar.sh com
rem TECLAS=1 e DESCARTAR=1): simula os cenários de lab\windows\simular.ps1 e
rem mede UMA ferramenta, a que está escrita em ferramenta.txt. Cada ferramenta
rem roda numa inicialização própria da máquina, para todas verem o mesmo estado.
rem O produto vai para o volume SAIDA.
setlocal
set CD_=%~dp0
set S=
for %%v in (D E F G H I) do vol %%v: 2>nul | find "SAIDA" >nul && set S=%%v:
echo TAREFA-INICIO^|%~f0 > COM1
if "%S%"=="" echo ERRO^|volume SAIDA nao encontrado > COM1 & goto fim
set /p F=<"%CD_%ferramenta.txt"
echo T^| ferramenta: %F% > COM1
ver > %S%\sistema.txt
set M=powershell -NoProfile -ExecutionPolicy Bypass -File "%CD_%medir.ps1"
mkdir %S%\produto
rem pentefino-rapido, pentefino-completo e pentefino-direto (completo gravado direto no zip)
set PERFIL=%F:~10%
set EXTRA=
if /i "%F%"=="pentefino-direto" set PERFIL=completo
if /i "%F%"=="pentefino-direto" set EXTRA=-direto-no-zip

rem o Pente-fino compara com a linha de base, coletada antes do ataque e fora da medição
if /i "%F:~0,9%"=="pentefino" "%CD_%pentefino.exe" coletar -caso BASE -responsavel Laboratorio -perfil %PERFIL% -saida %S%\base -analisar=false -silencioso > %S%\base.txt 2>&1

powershell -NoProfile -ExecutionPolicy Bypass -File "%CD_%lab\windows\simular.ps1" -EstouNoLaboratorio > %S%\simulacao.log 2>&1
echo T^| simulacao: saida %ERRORLEVEL% > COM1
timeout /t 20 /nobreak > nul

rem as ferramentas rodam do disco da máquina; a cópia fica fora da medição
mkdir C:\cmp
if /i "%F:~0,9%"=="pentefino" copy /y "%CD_%pentefino.exe" C:\cmp\ > nul
if /i "%F%"=="velociraptor" copy /y "%CD_%velociraptor.exe" C:\cmp\ > nul
if /i "%F%"=="cylr" copy /y "%CD_%CyLR.exe" C:\cmp\ > nul

echo T^| coleta: inicio %TIME% > COM1
if /i "%F:~0,9%"=="pentefino" %M% coleta %S% C:\cmp\pentefino.exe coletar -caso COMPARATIVO -responsavel Laboratorio -perfil %PERFIL% -saida %S%\produto -analisar=false -silencioso %EXTRA%
if /i "%F%"=="cylr" %M% coleta %S% C:\cmp\CyLR.exe -od %S%\produto
rem sem servidor: os artefatos do Windows que vêm na ferramenta, um a um
if /i "%F%"=="velociraptor" %M% coleta %S% C:\cmp\velociraptor.exe artifacts collect --nobanner --output %S%\produto\coleta.zip Windows.System.Pslist Windows.Network.Netstat Windows.Sys.StartupItems Windows.System.TaskScheduler Windows.System.Services Windows.Sys.Users Windows.System.LocalAdmins Windows.System.DNSCache Windows.Persistence.PermanentWMIEvents Windows.EventLogs.Evtx Windows.Forensics.Prefetch Windows.Forensics.Lnk Windows.Applications.Chrome.History Windows.Forensics.Usn Windows.NTFS.MFT Windows.Forensics.SRUM Windows.Detection.Amcache
echo T^| coleta: fim %TIME% > COM1
type %S%\medida-coleta.txt > COM1
dir /s /-c %S%\produto | find "File(s)" > COM1
:fim
echo TAREFA-CONCLUIDA > COM1
