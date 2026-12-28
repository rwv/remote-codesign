package client

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

func platformVerify(ctx context.Context, file string) error {
	return VerifyWindows(ctx, file)
}

// VerifyWindows checks every embedded signature and fails on a missing timestamp.
func VerifyWindows(ctx context.Context, file string) error {
	tool, err := exec.LookPath("signtool.exe")
	if err != nil {
		sdk := filepath.Join(os.Getenv("ProgramFiles(x86)"), "Windows Kits", "10", "bin", "*")
		var found []string
		if runtime.GOARCH == "arm64" {
			found, _ = filepath.Glob(filepath.Join(sdk, "arm64", "signtool.exe"))
		}
		if len(found) == 0 {
			found, _ = filepath.Glob(filepath.Join(sdk, "x64", "signtool.exe"))
		}
		if len(found) == 0 {
			return errors.New("Windows SDK signtool.exe is required")
		}
		tool = found[len(found)-1]
	}
	abs, err := filepath.Abs(file)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, tool, "verify", "/pa", "/all", "/tw", abs)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
