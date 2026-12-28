package signer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/rwv/remote-codesign/internal/wire"
	"github.com/sassoftware/relic/v8/lib/pkcs7"
)

func TestEncryptedDispatch(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	check(err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	check(err)
	leaf, err := x509.ParseCertificate(der)
	check(err)
	service, err := age.GenerateHybridIdentity()
	check(err)
	client, err := age.GenerateHybridIdentity()
	check(err)
	config := Config{State: t.TempDir(), Listen: "127.0.0.1:1", Service: "test", Formats: []string{"pe", "msi", "cab"}, Pin: wire.Pin(leaf)}
	s := Server{Config: config, Identity: service, Device: Device{Key: key, Chain: []*x509.Certificate{leaf}}}
	check(s.Init())
	send := func(body []byte, admin bool, want int) []byte {
		req := httptest.NewRequest("POST", "/v1/sign", bytes.NewReader(body))
		req.Header.Set("X-Forwarded-For", "127.0.0.1")
		rec := httptest.NewRecorder()
		s.Handler(admin).ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("status=%d expected %d", rec.Code, want)
		}
		return rec.Body.Bytes()
	}
	send([]byte("plaintext"), false, 400)
	for i, format := range []string{"pe", "msi", "cab"} {
		m := wire.Manifest{Version: 1, ID: strings.Repeat(string("abc"[i]), 32), Digest: wire.SHA([]byte("fixture")), Service: "test", ReplyTo: client.Recipient().String(), Format: format}
		req := func() ([]byte, []byte) {
			raw, err := json.Marshal(m)
			check(err)
			b, err := wire.Seal(service.Recipient(), wire.Request{Manifest: raw})
			check(err)
			return b, raw
		}
		ciphertext, raw := req()
		send(ciphertext, false, 403)
		first := send(ciphertext, true, 200)
		if !bytes.Equal(first, send(ciphertext, true, 200)) {
			t.Fatal("retry signed twice")
		}
		var result wire.Response
		check(wire.Open(client, first, &result))
		if result.Audience != wire.Audience(raw) {
			t.Fatal("wrong manifest")
		}
		doc, err := pkcs7.Unmarshal(result.Signature)
		check(err)
		sig, err := doc.Content.Verify(nil, false)
		check(err)
		if !sig.Certificate.Equal(leaf) {
			t.Fatal("wrong signer")
		}
		m.Digest = wire.SHA([]byte("other"))
		conflicting, _ := req()
		send(conflicting, true, 409)
		check(os.Remove(filepath.Join(config.State, m.ID+".age")))
		send(ciphertext, true, 409)
	}
}
