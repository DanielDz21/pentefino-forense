//go:build !windows

package collector

import (
	"context"
	"errors"
	"io"
)

func modulosDoKernel(context.Context, Env, io.Writer) error {
	return errors.New("a relação de módulos do kernel por NtQuerySystemInformation só existe no Windows")
}
