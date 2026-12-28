package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRecursiveFiles(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	if err := os.MkdirAll("dist/nested dir", 0700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"dist/app.exe", "dist/nested dir/a.dll", "dist/a.msi", "dist/not-a-target.txt"} {
		if err := os.WriteFile(p, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := paths([]string{"dist/**/*.exe", "dist/**/*.dll", "dist/**/*.msi", "dist/app.exe"})
	if err != nil || len(got) != 3 {
		t.Fatal(got, err)
	}
	if grouped, err := paths([]string{"dist/**/*.{exe,dll,msi,cab}"}); err != nil || len(grouped) != 3 {
		t.Fatal(grouped, err)
	}
	if _, err = paths([]string{"dist/**/*.exe", "dist/**/*.cab"}); err == nil {
		t.Fatal("missing target")
	}
	if _, err = paths([]string{filepath.Join("dist", "not-a-target.txt")}); err == nil {
		t.Fatal("untyped target")
	}
}
