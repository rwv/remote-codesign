package signer

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"github.com/rwv/remote-codesign/internal/wire"
	ac "github.com/sassoftware/relic/v8/lib/authenticode"
	"github.com/sassoftware/relic/v8/lib/certloader"
	"github.com/sassoftware/relic/v8/lib/pkcs7"
	"github.com/sassoftware/relic/v8/lib/pkcs9"
	"time"
)

type Device struct {
	Key   crypto.Signer
	Chain []*x509.Certificate
}

func (d Device) Validate(pin string) error {
	if len(d.Chain) == 0 || d.Key == nil {
		return errors.New("no device")
	}
	leaf := d.Chain[0]
	if wire.Pin(leaf) != pin || time.Now().Before(leaf.NotBefore) || time.Now().After(leaf.NotAfter) ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("wrong or expired code signing certificate")
	}
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageCodeSigning {
			return nil
		}
	}
	return errors.New("missing code signing EKU")
}

// Only the fixed Authenticode indirect data for these three formats may be signed.
func (d Device) Sign(ctx context.Context, format string, digest []byte) ([]byte, error) {
	if len(digest) != 32 {
		return nil, errors.New("expected SHA-256")
	}
	if format == "msi" {
		bundle := &certloader.Certificate{Leaf: d.Chain[0], Certificates: d.Chain, PrivateKey: d.Key}
		ts, err := ac.SignMSIImprint(ctx, digest, crypto.SHA256, bundle, nil)
		if err != nil {
			return nil, err
		}
		return ts.Raw, nil
	}
	if format != "pe" && format != "cab" {
		return nil, errors.New("unsupported format")
	}
	pd := ac.PEDigest{Hash: crypto.SHA256, Imprint: digest}
	content, err := pd.GetIndirect()
	if err != nil {
		return nil, err
	}
	if format == "cab" {
		content.Data.Type = ac.OidSpcCabImageData
	}
	builder := pkcs7.NewBuilder(d.Key, d.Chain, crypto.SHA256)
	if err = builder.SetContent(ac.OidSpcIndirectDataContent, content); err != nil {
		return nil, err
	}
	if err = builder.AddAuthenticatedAttribute(ac.OidSpcStatementType, ac.SpcSpStatementType{Type: ac.OidSpcIndividualPurpose}); err != nil {
		return nil, err
	}
	if err = builder.AddAuthenticatedAttribute(ac.OidSpcSpOpusInfo, ac.SpcSpOpusInfo{}); err != nil {
		return nil, err
	}
	doc, err := builder.Sign()
	if err != nil {
		return nil, err
	}
	ts, err := pkcs9.TimestampAndMarshal(ctx, doc, nil, true)
	if err != nil {
		return nil, err
	}
	return ts.Raw, nil
}
