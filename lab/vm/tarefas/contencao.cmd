@echo off
rem Prova do "pentefino conter" dentro do Windows: o CD traz pentefino.exe,
rem contencao.ps1 e este arquivo (como tarefa.cmd). O resultado vai para
rem contencao.txt no volume SAIDA. Use DESCARTAR=1 e REDE=isolada.
setlocal
set CD_=%~dp0
set S=
for %%v in (D E F G H I) do vol %%v: 2>nul | find "SAIDA" >nul && set S=%%v:
echo TAREFA-INICIO^|%~f0 > COM1
if "%S%"=="" echo ERRO^|volume SAIDA nao encontrado > COM1 & goto fim
ver > COM1
powershell -NoProfile -ExecutionPolicy Bypass -File "%CD_%contencao.ps1" -Pf "%CD_%pentefino.exe" -S %S%\ > %S%\contencao.txt 2>&1
echo T^| contencao: saida %ERRORLEVEL% %TIME% > COM1
:fim
echo TAREFA-CONCLUIDA > COM1
