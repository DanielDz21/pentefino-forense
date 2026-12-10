# Atalhos de teste

Os arquivos `.lnk` vêm da pasta `Lnk.Test/TestFiles` do projeto
[EricZimmerman/Lnk](https://github.com/EricZimmerman/Lnk) (licença MIT,
Copyright (c) Eric Zimmerman), base da ferramenta LECmd. Foram renomeados de
`.test` para `.lnk`:

| Arquivo aqui | Arquivo de origem |
|---|---|
| `remote.file.xp.lnk`, `local.directory.seven.lnk`, `local.file.xp.lnk`, `unicodeNetworkPath.lnk` | `Misc/*.test` |
| `WindowsUpdate.vista.lnk` | `WinVista/Windows Update.lnk` |
| `WordPad.xp.lnk` | `WinXP/WordPad.lnk` |
| `PhotosApp.win81.lnk` | `Win8.1/PhotosApp.lnk` |
| `Notepad.win10.lnk` | `Win10/Notepad.lnk` |
| `invalido.lnk` | `Bad/$I2GXWHL.lnk` (arquivo da Lixeira, sem assinatura de atalho) |

Os valores esperados em `TestConfereComLECmd` (caminhos, volume, nome da
máquina, MAC, droids e horário do droid) são os que os testes daquele projeto
exigem em `TestMain.cs` para os mesmos arquivos.
