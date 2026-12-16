@echo off
rem Cenários de memória do Windows: o CD traz memoria.ps1 e este arquivo (como
rem tarefa.cmd). Use MEMORIA=1 no lab/vm/rodar.sh: quando o roteiro avisa, a
rem memória da máquina é copiada para a pasta de saída (ram.bruta), com o que
rem o Windows informou no mesmo instante (referencia.txt).
rem Se o CD trouxer também o pentefino.exe, antes dos cenários é feita uma
rem coleta de verdade para o volume SAIDA (pasta coleta), para comparar o que
rem a coleta listou com o que a memória mostra.
setlocal
set CD_=%~dp0
rem avisa logo que começou, para a tarefa não ser chamada de novo durante a coleta
echo TAREFA-INICIO^|%~f0 > COM1
if not exist "%CD_%pentefino.exe" goto cenarios
set S=
for %%v in (D E F G H I) do vol %%v: 2>nul | find "SAIDA" >nul && set S=%%v:
if "%S%"=="" goto cenarios
"%CD_%pentefino.exe" coletar -caso LAB-MEMORIA -responsavel Laboratorio -saida %S%\coleta -analisar=false -silencioso > %S%\coleta.txt 2>&1
:cenarios
powershell -NoProfile -ExecutionPolicy Bypass -File "%CD_%memoria.ps1"
