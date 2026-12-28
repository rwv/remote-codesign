// codesignd accepts encrypted requests. Build with -tags piv for production.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"

	"filippo.io/age"
	"github.com/pelletier/go-toml/v2"
	"github.com/rwv/remote-codesign/internal/signer"
)

func main() {
	config := flag.String("config", "config.toml", "server policy")
	newID := flag.Bool("new-identity", false, "write a new hybrid identity to stdout, recipient to stderr")
	flag.Parse()
	if *newID {
		id, err := age.GenerateHybridIdentity()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Fprintln(os.Stderr, id.Recipient().String())
		fmt.Println(id.String())
		return
	}
	f, err := os.Open(*config)
	if err != nil {
		log.Fatal(err)
	}
	var srv signer.Server
	if err = toml.NewDecoder(f).DisallowUnknownFields().Decode(&srv.Config); err != nil {
		log.Fatal(err)
	}
	f.Close()
	if err = setup(&srv); err != nil {
		log.Fatal(err)
	}
	if err = srv.Init(); err != nil {
		log.Fatal(err)
	}
	tcp, err := net.Listen("tcp", srv.Config.Listen)
	if err != nil {
		log.Fatal(err)
	}
	if path := srv.Config.Socket; path != "" {
		if !strings.HasPrefix(path, "/") {
			log.Fatal("admin_socket must be an absolute path in a private directory")
		}
		local, err := net.Listen("unix", path)
		if err != nil {
			log.Fatal(err)
		}
		if err = os.Chmod(path, 0600); err != nil {
			log.Fatal(err)
		}
		go func() { log.Fatal(signer.HTTPServer(srv.Handler(true)).Serve(local)) }()
	}
	log.Printf("ready %s", tcp.Addr())
	log.Fatal(signer.HTTPServer(srv.Handler(false)).Serve(tcp))
}
