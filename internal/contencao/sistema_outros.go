//go:build !linux && !windows

package contencao

import "errors"

var errSemSuporte = errors.New("a contenção só existe para Linux e Windows")

func (sistemaReal) processo(int) (string, string, error) { return "", "", errSemSuporte }
func (sistemaReal) ancestrais() map[int]bool             { return map[int]bool{} }
func (sistemaReal) suspender(int) error                  { return errSemSuporte }
func (sistemaReal) retomar(int) error                    { return errSemSuporte }
