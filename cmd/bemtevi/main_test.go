package main

import "testing"

func TestAvmlAjudaTemAcquire(t *testing.T) {
	nova := "A portable volatile memory acquisition tool for Linux\n\nUsage: avml <COMMAND>\n\nCommands:\n  acquire  Acquire a memory snapshot\n  convert  Convert\n"
	antiga := "avml 0.14.0\nUsage: avml [OPTIONS] <FILENAME>\n\nOptions:\n      --compress  compress via snappy\n"
	if !avmlAjudaTemAcquire(nova) {
		t.Error("AVML novo não reconhecido")
	}
	if avmlAjudaTemAcquire(antiga) {
		t.Error("AVML antigo confundido com o novo")
	}
}
