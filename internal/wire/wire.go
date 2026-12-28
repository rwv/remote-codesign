// Package wire implements the versioned digest-only request envelope.
package wire

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"filippo.io/age"
)

const Limit = 256 << 10

type Manifest struct {
	Version int    `json:"v"`
	Service string `json:"service_id"`
	ID      string `json:"request_id"`
	Format  string `json:"format"`
	Digest  string `json:"authenticode_sha256"`
	ReplyTo string `json:"reply_to"`
}

type Request struct {
	Manifest []byte `json:"manifest"`
	Token    string `json:"oidc,omitempty"`
}
type Response struct {
	Audience  string `json:"audience"`
	Signature []byte `json:"pkcs7"`
}
type Route struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}
type Profile struct {
	Service   string  `json:"service_id"`
	Routes    []Route `json:"routes"`
	Recipient string  `json:"age_recipient"`
	Signer    string  `json:"signer_spki_sha256"`
	Primary   string  `json:"primary_spki_sha256,omitempty"`
	TSA       string  `json:"timestamp_url"`
}

func SHA(data []byte) string            { return fmt.Sprintf("%x", sha256.Sum256(data)) }
func Pin(cert *x509.Certificate) string { return SHA(cert.RawSubjectPublicKeyInfo) }
func Audience(b []byte) string          { return "urn:codesign:v1:" + SHA(b) }
func ValidHex(value string, n int) bool {
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) == n && value == hex.EncodeToString(raw)
}

func Strict(data []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

// Enforce one encoding for the signed manifest, including field order and key uniqueness.
func (r Request) Parse(service string) (Manifest, error) {
	var m Manifest
	if err := Strict(r.Manifest, &m); err != nil {
		return m, err
	}
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(r.Manifest, canonical) || m.Version != 1 || m.Service != service ||
		!ValidHex(m.ID, 16) || !ValidHex(m.Digest, 32) {
		return m, errors.New("invalid manifest")
	}
	return m, nil
}

func Seal(to *age.HybridRecipient, value any) ([]byte, error) {
	var b bytes.Buffer
	stream, err := age.Encrypt(&b, to)
	if err != nil {
		return nil, err
	}
	if err = json.NewEncoder(stream).Encode(value); err != nil {
		return nil, err
	}
	if err = stream.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func Read(r io.Reader, n int) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, int64(n)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > n {
		return nil, errors.New("message too large")
	}
	return data, nil
}

func Open(who *age.HybridIdentity, data []byte, value any) error {
	r, err := age.Decrypt(bytes.NewReader(data), who)
	if err != nil {
		return err
	}
	// Reading through EOF authenticates the last age chunk.
	body, err := Read(r, Limit)
	if err != nil {
		return err
	}
	return Strict(body, value)
}

func HTTP(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
}
