@echo off
rem Tarefa do roteiro do laboratório (lab/ROTEIRO.md) na máquina limpa: coleta
rem de linha de base, simulação dos cenários e as coletas depois dela. É um
rem arquivo de lote para a linha de base não ter nenhum PowerShell além do que
rem a própria coleta usa. Os pacotes vão para o volume SAIDA; a análise é feita
rem fora. Rode com DESCARTAR=1 para a máquina voltar a ficar limpa.
setlocal
set CD_=%~dp0
set S=
for %%v in (D E F G H I) do vol %%v: 2>nul | find "SAIDA" >nul && set S=%%v:
echo TAREFA-INICIO^|%~f0 > COM1
if "%S%"=="" echo ERRO^|volume SAIDA nao encontrado > COM1 & goto fim
ver > COM1
"%CD_%pentefino.exe" versao > COM1
echo T^| base: inicio %TIME% > COM1
"%CD_%pentefino.exe" coletar -caso LAB-BASE -responsavel Laboratorio -perfil completo -saida %S%\base -analisar=false -silencioso > %S%\base.txt 2>&1
echo T^| base: saida %ERRORLEVEL%, fim %TIME% > COM1
powershell -NoProfile -ExecutionPolicy Bypass -File "%CD_%lab\windows\simular.ps1" -EstouNoLaboratorio > %S%\simular.txt 2>&1
echo T^| simulacao: saida %ERRORLEVEL% > COM1
timeout /t 20 /nobreak > nul
echo T^| rapida: inicio %TIME% > COM1
"%CD_%pentefino.exe" coletar -caso LAB-RAPIDO -responsavel Laboratorio -saida %S%\rapido -analisar=false -silencioso > %S%\rapido.txt 2>&1
echo T^| rapida: saida %ERRORLEVEL%, fim %TIME% > COM1
echo T^| completa: inicio %TIME% > COM1
"%CD_%pentefino.exe" coletar -caso LAB-COMPLETO -responsavel Laboratorio -perfil completo -saida %S%\completo -analisar=false -silencioso > %S%\completo.txt 2>&1
echo T^| completa: saida %ERRORLEVEL%, fim %TIME% > COM1
:fim
echo TAREFA-CONCLUIDA > COM1
