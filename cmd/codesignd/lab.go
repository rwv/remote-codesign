//go:build lab && !piv

// The lab build has no PIV support and only listens on IPv4 loopback.
// All private keys are disposable and live only in this process.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"filippo.io/age"
	"flag"
	"github.com/rwv/remote-codesign/internal/signer"
	"github.com/rwv/remote-codesign/internal/wire"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

var algorithm = flag.String("lab-key", "p384", "ephemeral p384 or rsa")
var tsa = flag.String("lab-tsa", "http://timestamp.digicert.com", "timestamp URL")

func setup(s *signer.Server) error {
	c := &s.Config
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil || host != "127.0.0.1" || c.State == "" || c.Pin != "" {
		return errors.New("lab requires fresh loopback config")
	}
	var key crypto.Signer
	switch *algorithm {
	case "p384":
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa":
		key, err = rsa.GenerateKey(rand.Reader, 3072)
	default:
		return errors.New("unknown algorithm")
	}
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{Subject: pkix.Name{CommonName: "Ephemeral test " + *algorithm}, SerialNumber: serial,
		NotBefore: time.Now().Add(-5 * time.Minute), NotAfter: time.Now().Add(2 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return err
	}
	c.Pin = wire.Pin(cert)
	s.Identity = id
	s.Device = signer.Device{Key: key, Chain: []*x509.Certificate{cert}}
	profile := wire.Profile{Service: c.Service, Signer: c.Pin, Recipient: id.Recipient().String(), TSA: *tsa,
		Routes: []wire.Route{{Name: "loopback", URL: "http://" + c.Listen + "/v1/sign"}}}
	b, err := json.Marshal(profile)
	if err != nil {
		return err
	}
	if err = os.Mkdir(c.State, 0700); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(c.State, "test.cer"), der, 0600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(c.State, "profile.json"), b, 0600)
}
