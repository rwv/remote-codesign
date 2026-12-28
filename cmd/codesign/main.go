package main

import (
	"context"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/rwv/remote-codesign/internal/client"
	"github.com/rwv/remote-codesign/internal/wire"
)

func paths(patterns []string) ([]string, error) {
	seen := map[string]bool{}
	var files []string
	for _, pattern := range patterns {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}
		names := []string{pattern}
		if _, err := os.Lstat(pattern); os.IsNotExist(err) || strings.ContainsAny(pattern, "*?") {
			names, err = doublestar.FilepathGlob(pattern, doublestar.WithFailOnIOErrors(), doublestar.WithNoFollow(), doublestar.WithFilesOnly())
			if err != nil {
				return nil, err
			}
		}
		if len(names) == 0 {
			return nil, fmt.Errorf("pattern matched nothing: %s", pattern)
		}
		for _, name := range names {
			abs, err := filepath.Abs(name)
			if err != nil {
				return nil, err
			}
			if client.Format(abs) == "" {
				return nil, fmt.Errorf("unsupported file: %s", name)
			}
			if !seen[abs] {
				seen[abs] = true
				files = append(files, abs)
			}
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no files supplied")
	}
	slices.Sort(files)
	return files, nil
}

func main() {
	log.SetFlags(0)
	if len(os.Args) > 1 && os.Args[1] == "stdio" {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := client.Stdio(ctx, "/run/remote-codesign/admin.sock"); err != nil {
			log.Fatal(err)
		}
		return
	}
	var c client.Client
	source := flag.String("profile", "", "path to a public JSON profile")
	flag.StringVar(&c.SSH, "ssh", "", "use an existing SSH host alias")
	flag.StringVar(&c.Route, "route", os.Getenv("CODESIGN_ROUTE"), "auto or an exact configured route")
	appendMode := flag.Bool("append", false, "append to a pinned, timestamped PE signature")
	verify := flag.Bool("verify", false, "check all Windows signatures and timestamps without signing")
	check := flag.Bool("check-pe", false, "check primary PE signature integrity and timestamp only, without Windows trust validation")
	flag.Parse()
	if *check {
		if *appendMode || *verify || flag.NArg() != 1 {
			log.Fatal("--check-pe requires one file and no other mode")
		}
		if err := client.CheckPE(flag.Arg(0)); err != nil {
			log.Fatal(err)
		}
		log.Print("Verified PE signature integrity only. Use SignTool on Windows to check trust.")
		return
	}
	if *verify {
		if *appendMode || flag.NArg() == 0 {
			log.Fatal("--verify requires explicit file arguments without --append")
		}
		files, err := paths(flag.Args())
		if err != nil {
			log.Fatal(err)
		}
		for _, file := range files {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			err = client.VerifyWindows(ctx, file)
			cancel()
			if err != nil {
				log.Fatal(err)
			}
		}
		return
	}
	var raw []byte
	var err error
	switch {
	case *source != "":
		raw, err = os.ReadFile(*source)
	case os.Getenv("CODESIGN_PROFILE_B64") != "":
		raw, err = base64.StdEncoding.DecodeString(os.Getenv("CODESIGN_PROFILE_B64"))
	default:
		raw = []byte(os.Getenv("CODESIGN_PROFILE"))
	}
	if err != nil {
		log.Fatal(err)
	}
	if err = wire.Strict(raw, &c.Profile); err != nil {
		log.Fatal("supply a valid --profile file or CODESIGN_PROFILE JSON")
	}
	if err = c.Validate(); err != nil {
		log.Fatal(err)
	}
	args := flag.Args()
	if len(args) == 0 {
		args = strings.Split(os.Getenv("CODESIGN_FILES"), "\n")
	}
	files, err := paths(args)
	if err != nil {
		log.Fatal(err)
	}
	for _, file := range files {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		err = c.File(ctx, file, *appendMode)
		cancel()
		if err != nil {
			log.Fatalf("%s: %v", file, err)
		}
		log.Printf("Signed %s", file)
	}
}
