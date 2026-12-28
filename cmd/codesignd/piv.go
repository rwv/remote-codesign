//go:build piv && !lab

package main

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
	"github.com/go-piv/piv-go/v2/piv"
	"github.com/rwv/remote-codesign/internal/signer"
	"github.com/rwv/remote-codesign/internal/wire"
)

func credential(name string) (string, error) {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if !filepath.IsAbs(dir) {
		return "", errors.New("set CREDENTIALS_DIRECTORY")
	}
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return "", err
	}
	defer clear(data)
	return strings.TrimSpace(string(data)), nil
}
func setup(s *signer.Server) error {
	raw, err := credential("age-identity")
	if err != nil {
		return err
	}
	if s.Identity, err = age.ParseHybridIdentity(raw); err != nil {
		return errors.New("invalid age credential")
	}
	readers, err := piv.Cards()
	if err != nil {
		return err
	}
	for _, reader := range readers {
		if !strings.Contains(strings.ToLower(reader), "yubikey") {
			continue
		}
		yk, err := piv.Open(reader)
		if err != nil {
			continue
		}
		leaf, err := yk.Certificate(piv.SlotAuthentication)
		if err != nil || wire.Pin(leaf) != s.Config.Pin {
			yk.Close()
			continue
		}
		chain := []*x509.Certificate{leaf}
		if s.Config.Chain != "" {
			b, err := os.ReadFile(s.Config.Chain)
			if err != nil {
				return err
			}
			for len(strings.TrimSpace(string(b))) > 0 {
				block, rest := pem.Decode(b)
				if block == nil || block.Type != "CERTIFICATE" {
					return errors.New("invalid intermediate PEM")
				}
				ca, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					return err
				}
				if err = chain[len(chain)-1].CheckSignatureFrom(ca); err != nil {
					return err
				}
				chain = append(chain, ca)
				b = rest
			}
		}
		private, err := yk.PrivateKey(piv.SlotAuthentication, leaf.PublicKey, piv.KeyAuth{
			PINPolicy: piv.PINPolicyAlways,
			PINPrompt: func() (string, error) { return credential("piv-pin") },
		})
		if err != nil {
			return err
		}
		key, ok := private.(crypto.Signer)
		if !ok {
			return errors.New("slot cannot sign")
		}
		s.Device = signer.Device{Key: key, Chain: chain}
		return nil
	}
	return errors.New("no YubiKey matching 9a certificate pin")
}
