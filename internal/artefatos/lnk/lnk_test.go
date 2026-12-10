package lnk

import (
	"os"
	"path/filepath"
	"testing"
)

func ler(t testing.TB, nome string) *Atalho {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", nome))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Ler(b)
	if err != nil {
		t.Fatalf("%s: %v", nome, err)
	}
	if a.Tamanho != len(b) {
		t.Errorf("%s: atalho de %d bytes, lidos %d", nome, len(b), a.Tamanho)
	}
	return a
}

// Os valores esperados são os exigidos pelos testes do projeto
// EricZimmerman/Lnk (base do LECmd) para os mesmos arquivos.
func TestConfereComLECmd(t *testing.T) {
	type esperado struct {
		arquivo, destino, local, sufixo, rede, relativo  string
		tipo, serie, rotulo                              string
		maquina, mac, droidVolume, droidArquivo, criacao string
	}
	for _, e := range []esperado{
		{arquivo: "remote.file.xp.lnk",
			destino: `\\ALS-FICHIERS3\QUALITÉ\Archives\Méthodologie WAS\Norme de développement JAVA.doc`,
			sufixo:  `Archives\Méthodologie WAS\Norme de développement JAVA.doc`, rede: `\\ALS-FICHIERS3\QUALITÉ`,
			maquina: "als-fichiers3", mac: "00:0f:1f:f7:c0:dc", droidVolume: "00000000-0000-0000-0000-000000000000",
			droidArquivo: "ea461b34-9877-11da-80bd-000f1ff7c0dc", criacao: "2006-02-08 07:52:55"},
		{arquivo: "local.directory.seven.lnk", destino: `C:\Users\Administrator`, local: `C:\Users\`, sufixo: "Administrator",
			rede: `\\NETBOOK\Users`, relativo: `..\..\Administrator`, tipo: "fixa", serie: "502E1A8A", rotulo: "SSD-WIN7",
			maquina: "netbook", mac: "00:13:77:d3:4a:59", droidVolume: "4f7c66da-d320-4cc4-8d50-165dd98ebc01",
			droidArquivo: "136502ff-8c66-11df-b6eb-001377d34a59", criacao: "2010-07-10 20:59:48"},
		{arquivo: "WindowsUpdate.vista.lnk", destino: `D:\Windows\System32\wuapp.exe`, local: `D:\Windows\System32\wuapp.exe`,
			relativo: `..\..\..\..\Windows\System32\wuapp.exe`, tipo: "fixa", serie: "D85CC709", rotulo: "TestOS",
			maquina: "lh-ixn3n2mx5l20", mac: "f1:53:4b:e4:3d:84", droidVolume: "545b5616-9d9b-4f68-8fc9-98b391eeee2c",
			droidArquivo: "a7bdf3f4-6a85-11db-b5ae-f1534be43d84", criacao: "2006-11-02 15:20:21"},
		{arquivo: "WordPad.xp.lnk", destino: `C:\Program Files\Windows NT\Accessories\wordpad.exe`,
			local:    `C:\Program Files\Windows NT\Accessories\wordpad.exe`,
			relativo: `..\..\..\..\..\Program Files\Windows NT\Accessories\wordpad.exe`, tipo: "fixa", serie: "E0F7E847",
			maquina: "xppro", mac: "ff:bf:e3:1c:f8:45", droidVolume: "00000000-0000-0000-0000-000000000000",
			droidArquivo: "0a897547-b9e8-11e5-9ab2-ffbfe31cf845", criacao: "2016-01-13 11:23:16"},
	} {
		a := ler(t, e.arquivo)
		obtido := esperado{e.arquivo, a.Destino(), a.CaminhoLocal, a.SufixoComum, a.Compartilhamento, a.CaminhoRelativo,
			a.TipoUnidade, a.SerieVolume, a.RotuloVolume, a.Maquina, a.MAC, a.DroidVolume, a.DroidArquivo,
			a.CriacaoDroid.Format("2006-01-02 15:04:05")}
		if obtido != e {
			t.Errorf("%s:\n obtido   %+v\n esperado %+v", e.arquivo, obtido, e)
		}
	}
}

func TestSemLinkInfoUsaVariavelDeAmbiente(t *testing.T) {
	a := ler(t, "PhotosApp.win81.lnk")
	if a.Destino() != `%windir%\FileManager\PhotosApp.exe` || a.Icone != `%windir%\FileManager\PhotosApp.exe` || a.CaminhoRelativo != "" {
		t.Errorf("atalho inesperado: %+v", a)
	}
}

func TestDatasDoAlvoEUnicode(t *testing.T) {
	a := ler(t, "local.file.xp.lnk")
	if a.Destino() != `C:\WINDOWS\desktop.ini` || a.PastaTrabalho != `C:\WINDOWS` || a.TamanhoAlvo != 2 ||
		a.ModificacaoAlvo.Format("2006-01-02 15:04:05") != "2004-08-05 11:00:00" ||
		a.CriacaoAlvo.Format("2006-01-02 15:04:05") != "2004-08-19 12:16:19" {
		t.Errorf("atalho inesperado: %+v", a)
	}
	u := ler(t, "unicodeNetworkPath.lnk")
	if u.SufixoComum != `relay\说明.txt` || u.TamanhoAlvo != 941 {
		t.Errorf("caminho Unicode inesperado: %+v", u)
	}
}

func TestInvalidoECortado(t *testing.T) {
	b, _ := os.ReadFile("testdata/invalido.lnk")
	if _, err := Ler(b); err == nil {
		t.Error("arquivo sem assinatura deveria dar erro")
	}
	bom, _ := os.ReadFile("testdata/local.file.xp.lnk")
	if _, err := Ler(bom[:100]); err == nil {
		t.Error("atalho cortado no meio da lista de itens deveria dar erro")
	}
	if p := Procurar(append(append([]byte("lixo"), bom...), bom...)); len(p) != 2 || p[0] != 4 || p[1] != 4+len(bom) {
		t.Errorf("Procurar devolveu %v", p)
	}
}

func FuzzLer(f *testing.F) {
	arqs, _ := filepath.Glob("testdata/*.lnk")
	for _, a := range arqs {
		b, _ := os.ReadFile(a)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if a, err := Ler(b); err == nil {
			_ = a.Destino()
			if a.Tamanho > len(b) {
				t.Fatalf("tamanho %d maior que a entrada %d", a.Tamanho, len(b))
			}
		}
	})
}
