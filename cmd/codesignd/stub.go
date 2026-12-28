//go:build !piv && !lab

package main

import (
	"errors"
	"github.com/rwv/remote-codesign/internal/signer"
)

func setup(*signer.Server) error { return errors.New("use -tags piv to enable the hardware provider") }
