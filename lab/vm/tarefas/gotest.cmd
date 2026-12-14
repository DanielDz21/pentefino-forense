@echo off
rem Roda os testes do Go dentro do Windows, sem rede: o CD traz o Go
rem (go.zip, de go.dev/dl), o código com as dependências já copiadas para
rem vendor/ (fonte.zip, feito por lab/vm/preparar_gotest.sh) e este arquivo.
rem O resultado vai para gotest.txt no volume SAIDA. Use DESCARTAR=1.
setlocal
set CD_=%~dp0
set S=
for %%v in (D E F G H I) do vol %%v: 2>nul | find "SAIDA" >nul && set S=%%v:
echo TAREFA-INICIO^|%~f0 > COM1
if "%S%"=="" echo ERRO^|volume SAIDA nao encontrado > COM1 & goto fim
mkdir C:\lab-go C:\lab-fonte 2>nul
tar -xf "%CD_%go.zip" -C C:\lab-go
tar -xf "%CD_%fonte.zip" -C C:\lab-fonte
echo T^| extraido %TIME% > COM1
set GOROOT=C:\lab-go\go
set PATH=C:\lab-go\go\bin;%PATH%
set GOFLAGS=-mod=vendor
set GOPROXY=off
set GOTOOLCHAIN=local
set GOCACHE=C:\lab-go\cache
set GOTMPDIR=
cd /d C:\lab-fonte
go version > %S%\gotest.txt 2>&1
go vet ./... >> %S%\gotest.txt 2>&1
echo T^| vet: saida %ERRORLEVEL% %TIME% > COM1
go test ./... >> %S%\gotest.txt 2>&1
echo T^| test: saida %ERRORLEVEL% %TIME% > COM1
:fim
echo TAREFA-CONCLUIDA > COM1
