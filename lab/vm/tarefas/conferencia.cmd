@echo off
rem Conferência dos leitores com as ferramentas de Eric Zimmerman dentro do
rem Windows, sem rede: é o que o workflow conferencia.yml faz num runner. O CD
rem traz o pentefino.exe, as ferramentas (ez\*.zip), o runtime do .NET
rem (dotnet.zip), o conferencia.ps1 e este arquivo (lab/vm/preparar_conferencia.sh
rem monta a pasta). As saídas vão para o volume SAIDA e a comparação é feita
rem fora, por lab/conferir_ez.py. Use DESCARTAR=1.
setlocal
set CD_=%~dp0
set S=
for %%v in (D E F G H I) do vol %%v: 2>nul | find "SAIDA" >nul && set S=%%v:
echo TAREFA-INICIO^|%~f0 > COM1
if "%S%"=="" echo ERRO^|volume SAIDA nao encontrado > COM1 & goto fim
powershell -NoProfile -ExecutionPolicy Bypass -File "%CD_%conferencia.ps1" -Cd "%CD_%." -Saida %S%\ > %S%\conferencia.txt 2>&1
echo T^| conferencia: saida %ERRORLEVEL% %TIME% > COM1
:fim
echo TAREFA-CONCLUIDA > COM1
