package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// Imagem de contêiner da central, no formato OCI (um tar com oci-layout,
// index.json e os blobs). Uma camada só, sem sistema por baixo: o binário é
// estático. Roda com o usuário 65532, dono de /srv/pentefino. Não leva
// certificados de autoridades: quem usar webhook ou carimbo do tempo por
// HTTPS monta os da máquina em /etc/ssl/certs.
const usuarioDaImagem = 65532

func montarImagem(versao, arq string, bin []byte, doc map[string][]byte) ([]byte, error) {
	data := time.Unix(dataFixa, 0).UTC()
	var camada bytes.Buffer
	w := tar.NewWriter(&camada)
	pasta := func(nome string, modo int64, uid int) error {
		return w.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: nome, Mode: modo, Uid: uid, Gid: uid, ModTime: data, Format: tar.FormatPAX})
	}
	arqv := func(nome string, modo int64, dados []byte) error {
		if err := w.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: nome, Mode: modo, Size: int64(len(dados)), ModTime: data, Format: tar.FormatPAX}); err != nil {
			return err
		}
		_, err := w.Write(dados)
		return err
	}
	passos := []error{
		pasta("etc/", 0o755, 0),
		arqv("etc/passwd", 0o644, []byte("root:x:0:0:root:/:/sbin/nologin\npentefino:x:65532:65532:pentefino:/srv/pentefino:/sbin/nologin\n")),
		arqv("etc/group", 0o644, []byte("root:x:0:\npentefino:x:65532:\n")),
		pasta("srv/", 0o755, 0),
		pasta("srv/pentefino/", 0o750, usuarioDaImagem),
		pasta("tmp/", 0o1777, 0),
		pasta("usr/", 0o755, 0),
		pasta("usr/bin/", 0o755, 0),
		arqv("usr/bin/pentefino", 0o755, bin),
		pasta("usr/share/", 0o755, 0),
		pasta("usr/share/doc/", 0o755, 0),
		pasta("usr/share/doc/"+nomePacote+"/", 0o755, 0),
		arqv("usr/share/doc/"+nomePacote+"/LICENSE", 0o644, doc["LICENSE"]),
		arqv("usr/share/doc/"+nomePacote+"/NOTICE", 0o644, doc["NOTICE"]),
		w.Close(),
	}
	for _, err := range passos {
		if err != nil {
			return nil, err
		}
	}
	camadaGz, err := gzipFixo(camada.Bytes())
	if err != nil {
		return nil, err
	}
	soma := func(b []byte) string { h := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(h[:]) }
	criado := data.Format(time.RFC3339)
	rotulos := map[string]string{
		"org.opencontainers.image.title":       "pentefino-central",
		"org.opencontainers.image.description": "Central do Pente-fino Forense: recebe, confere e analisa pacotes de coleta",
		"org.opencontainers.image.version":     versao,
		"org.opencontainers.image.source":      endereco,
		"org.opencontainers.image.licenses":    licenca,
	}
	config, err := json.Marshal(map[string]any{
		"created": criado, "architecture": arq, "os": "linux",
		"config": map[string]any{
			"User": "65532:65532", "WorkingDir": "/srv/pentefino",
			"Env":          []string{"PATH=/usr/bin", "HOME=/srv/pentefino", "TMPDIR=/tmp"},
			"Entrypoint":   []string{"/usr/bin/pentefino", "central"},
			"Cmd":          []string{"-pasta", "/srv/pentefino"},
			"Volumes":      map[string]any{"/srv/pentefino": map[string]any{}},
			"ExposedPorts": map[string]any{"8443/tcp": map[string]any{}},
			"Labels":       rotulos,
		},
		"rootfs":  map[string]any{"type": "layers", "diff_ids": []string{soma(camada.Bytes())}},
		"history": []map[string]any{{"created": criado, "created_by": "pentefino cmd/pacotes " + versao}},
	})
	if err != nil {
		return nil, err
	}
	desc := func(tipo string, b []byte) map[string]any {
		return map[string]any{"mediaType": tipo, "digest": soma(b), "size": len(b)}
	}
	manifesto, err := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": desc("application/vnd.oci.image.config.v1+json", config),
		"layers": []any{desc("application/vnd.oci.image.layer.v1.tar+gzip", camadaGz)},
	})
	if err != nil {
		return nil, err
	}
	dm := desc("application/vnd.oci.image.manifest.v1+json", manifesto)
	nome := "pentefino-central:" + versao
	dm["annotations"] = map[string]string{"org.opencontainers.image.ref.name": versao, "io.containerd.image.name": "docker.io/library/" + nome}
	dm["platform"] = map[string]string{"architecture": arq, "os": "linux"}
	indice, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": []any{dm}})
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	t := tar.NewWriter(&out)
	blob := func(b []byte) arquivo { return arquivo{"blobs/sha256/" + soma(b)[7:], 0o644, b} }
	itens := []arquivo{{"oci-layout", 0o644, []byte(`{"imageLayoutVersion":"1.0.0"}`)}, {"index.json", 0o644, indice}, blob(manifesto), blob(config), blob(camadaGz)}
	for _, d := range []string{"blobs/", "blobs/sha256/"} {
		if err := t.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: d, Mode: 0o755, ModTime: data, Format: tar.FormatPAX}); err != nil {
			return nil, err
		}
	}
	for _, a := range itens {
		if err := t.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: a.caminho, Mode: int64(a.modo), Size: int64(len(a.dados)), ModTime: data, Format: tar.FormatPAX}); err != nil {
			return nil, err
		}
		if _, err := t.Write(a.dados); err != nil {
			return nil, err
		}
	}
	if err := t.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
