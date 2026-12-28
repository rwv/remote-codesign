//go:build !windows

package client

import (
	"context"
	"errors"
)

func VerifyWindows(context.Context, string) error {
	return errors.New("Windows SDK verification requires Windows")
}

// Cross-platform checks validate embedded signatures, digest and pin.
// Windows release jobs must additionally run SignTool.
func platformVerify(context.Context, string) error { return nil }
