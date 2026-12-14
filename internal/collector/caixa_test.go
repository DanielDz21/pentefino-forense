package collector

import "testing"

// No Windows 11 a pasta do sistema vem como C:\WINDOWS de uma fonte e
// C:\Windows de outra. No pacote as duas têm de virar uma grafia só, a
// primeira, senão o manifesto aponta para um caminho que não existe fora do
// Windows.
func TestCaixaDasPastas(t *testing.T) {
	var c caixaDasPastas
	for _, caso := range [][2]string{
		{"arquivos/C/WINDOWS/Prefetch/CMD.EXE-1.pf", "arquivos/C/WINDOWS/Prefetch/CMD.EXE-1.pf"},
		{"arquivos/C/Windows/appcompat/Programs/Amcache.hve", "arquivos/C/WINDOWS/appcompat/Programs/Amcache.hve"},
		{"arquivos/c/windows/APPCOMPAT/Programs/Amcache.hve.LOG1", "arquivos/C/WINDOWS/appcompat/Programs/Amcache.hve.LOG1"},
		{"Arquivos/C/Users/Ana/NTUSER.DAT", "arquivos/C/Users/Ana/NTUSER.DAT"},
		{"arquivos/C/users/ana/ntuser.dat.LOG1", "arquivos/C/Users/Ana/ntuser.dat.LOG1"},
		{"sistema/host.json", "sistema/host.json"},
		{"coleta.log", "coleta.log"},
	} {
		if got := c.acertar(caso[0]); got != caso[1] {
			t.Errorf("%s: veio %s, queria %s", caso[0], got, caso[1])
		}
	}
}
