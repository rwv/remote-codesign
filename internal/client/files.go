package client

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"debug/pe"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rwv/remote-codesign/internal/wire"
	ac "github.com/sassoftware/relic/v8/lib/authenticode"
	"github.com/sassoftware/relic/v8/lib/binpatch"
	"github.com/sassoftware/relic/v8/lib/cabfile"
	"github.com/sassoftware/relic/v8/lib/comdoc"
	"github.com/sassoftware/relic/v8/lib/pkcs7"
	"github.com/sassoftware/relic/v8/lib/pkcs9"
	"github.com/sassoftware/relic/v8/lib/x509tools"
	"github.com/sassoftware/relic/v8/signers/sigerrors"
)

var nested = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 4, 1}

func Format(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".exe", ".dll":
		return "pe"
	case ".cab":
		return "cab"
	case ".msi":
		return "msi"
	}
	return ""
}

func stamp(ctx context.Context, addr string, doc *pkcs7.ContentInfoSignedData) ([]byte, error) {
	u, err := url.Parse(addr)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("invalid timestamp URL")
	}
	si := &doc.Content.SignerInfos[0]
	hash := sha256.Sum256(si.EncryptedDigest)
	msg, req, err := pkcs9.NewRequest(addr, crypto.SHA256, hash[:])
	if err != nil {
		return nil, err
	}
	res, err := wire.HTTP(25 * time.Second).Do(req.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("timestamp HTTP %d", res.StatusCode)
	}
	body, err := wire.Read(res.Body, wire.Limit)
	if err != nil {
		return nil, err
	}
	token, err := msg.ParseResponse(body)
	if err != nil {
		return nil, err
	}
	si.RawContent = nil
	if err = pkcs9.AddStampToSignedAuthenticode(si, *token); err != nil {
		return nil, err
	}
	return doc.Marshal()
}

func verifyResponse(raw []byte, format, pin string, digest []byte) (*pkcs7.ContentInfoSignedData, error) {
	doc, err := pkcs7.Unmarshal(raw)
	if err != nil {
		return nil, err
	}
	if len(doc.Content.SignerInfos) != 1 || len(doc.Content.SignerInfos[0].UnauthenticatedAttributes) != 0 ||
		!doc.Content.ContentInfo.ContentType.Equal(ac.OidSpcIndirectDataContent) {
		return nil, errors.New("unexpected signature structure")
	}
	sig, err := doc.Content.Verify(nil, false)
	if err != nil {
		return nil, err
	}
	if wire.Pin(sig.Certificate) != pin {
		return nil, errors.New("wrong signing certificate")
	}
	var info ac.DigestInfo
	if format == "msi" {
		var v ac.SpcIndirectDataContentMsi
		if err = doc.Content.ContentInfo.Unmarshal(&v); err != nil {
			return nil, err
		}
		info = v.MessageDigest
	} else {
		var v ac.SpcIndirectDataContentPe
		if err = doc.Content.ContentInfo.Unmarshal(&v); err != nil {
			return nil, err
		}
		expected := ac.OidSpcPeImageData
		if format == "cab" {
			expected = ac.OidSpcCabImageData
		}
		if !v.Data.Type.Equal(expected) {
			return nil, errors.New("wrong signed format")
		}
		info = v.MessageDigest
	}
	hash, ok := x509tools.PkixDigestToHash(info.DigestAlgorithm)
	if !ok || hash != crypto.SHA256 || !bytes.Equal(digest, info.Digest) {
		return nil, errors.New("wrong signed digest")
	}
	return doc, nil
}

// A nested signature lives inside the original SignerInfo. Keep the existing
// signature and timestamp and require exactly one pinned SHA-256 primary.
func primary(f *os.File, pin string) (*pkcs7.ContentInfoSignedData, error) {
	if !wire.ValidHex(pin, 32) {
		return nil, errors.New("append requires primary_spki_sha256")
	}
	sigs, err := ac.VerifyPE(f, false)
	if err != nil {
		return nil, err
	}
	if len(sigs) != 1 || sigs[0].ImageHashFunc != crypto.SHA256 || wire.Pin(sigs[0].Certificate) != pin ||
		sigs[0].CounterSignature == nil {
		return nil, errors.New("expected one timestamped primary signature matching the pin")
	}
	image, err := pe.NewFile(f)
	if err != nil {
		return nil, err
	}
	defer image.Close()
	var table pe.DataDirectory
	switch h := image.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		table = h.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_SECURITY]
	case *pe.OptionalHeader64:
		table = h.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_SECURITY]
	default:
		return nil, errors.New("unknown PE header")
	}
	if table.Size < 9 || table.Size > 16<<20 {
		return nil, errors.New("unexpected PE certificate table")
	}
	b := make([]byte, table.Size)
	if _, err = f.ReadAt(b, int64(table.VirtualAddress)); err != nil {
		return nil, err
	}
	length := binary.LittleEndian.Uint32(b)
	if length <= 8 || length > table.Size || binary.LittleEndian.Uint16(b[6:]) != 2 {
		return nil, errors.New("unexpected WIN_CERTIFICATE")
	}
	doc, err := pkcs7.Unmarshal(b[8:length])
	if err != nil {
		return nil, err
	}
	if len(doc.Content.SignerInfos) != 1 {
		return nil, errors.New("unexpected signer count")
	}
	for _, a := range doc.Content.SignerInfos[0].UnauthenticatedAttributes {
		if a.Type.Equal(nested) {
			return nil, errors.New("already dual signed")
		}
	}
	return doc, nil
}

func unsigned(f *os.File, format string) error {
	var err error
	var expected string
	switch format {
	case "pe":
		_, err = ac.VerifyPE(f, false)
		expected = "PECOFF"
	case "msi":
		_, err = ac.VerifyMSI(f, false)
		expected = "MSI"
	case "cab":
		_, err = ac.VerifyCab(f, false)
		expected = "cabinet"
	default:
		return errors.New("unsupported file")
	}
	var absent sigerrors.NotSignedError
	if errors.As(err, &absent) && absent.Type == expected {
		return nil
	}
	if err != nil {
		return fmt.Errorf("invalid input signature: %w", err)
	}
	return errors.New("refusing to replace an existing signature")
}

func applyPatch(f *os.File, out string, p *binpatch.PatchSet, fix bool) error {
	if err := p.Apply(f, out); err != nil {
		return err
	}
	if !fix {
		return nil
	}
	target, err := os.OpenFile(out, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer target.Close()
	return ac.FixPEChecksum(target)
}

func prepare(f *os.File, out, format string) ([]byte, func([]byte) error, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, nil, err
	}
	switch format {
	case "pe":
		pd, err := ac.DigestPE(f, crypto.SHA256, false)
		if err != nil {
			return nil, nil, err
		}
		return pd.Imprint, func(raw []byte) error {
			patch, err := pd.MakePatch(raw)
			if err != nil {
				return err
			}
			return applyPatch(f, out, patch, true)
		}, nil
	case "cab":
		cd, err := cabfile.Digest(f, crypto.SHA256)
		if err != nil {
			return nil, nil, err
		}
		return cd.Imprint, func(raw []byte) error { return applyPatch(f, out, cd.MakePatch(raw), false) }, nil
	case "msi":
		doc, err := comdoc.ReadFile(f)
		if err != nil {
			return nil, nil, err
		}
		digest, meta, err := ac.DigestMSI(doc, crypto.SHA256, true)
		if err != nil {
			return nil, nil, err
		}
		return digest, func(raw []byte) error {
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return err
			}
			dst, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return err
			}
			_, err = io.Copy(dst, f)
			closeErr := dst.Close()
			if err != nil {
				return err
			}
			if closeErr != nil {
				return closeErr
			}
			tmp, err := comdoc.WritePath(out)
			if err != nil {
				return err
			}
			if err = ac.InsertMSISignature(tmp, raw, meta); err != nil {
				tmp.Close()
				return err
			}
			return tmp.Close()
		}, nil
	}
	return nil, nil, errors.New("unsupported file")
}

// CheckPE checks the primary signature of a hash-pinned vendor image. It
// makes no trust decision about the certificate chain or nested signatures.
func CheckPE(name string) error {
	if Format(name) != "pe" {
		return errors.New("expected an EXE or DLL")
	}
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	images, err := ac.VerifyPE(f, false)
	if err != nil {
		return err
	}
	if len(images) == 0 {
		return errors.New("missing PE signature")
	}
	for _, image := range images {
		if image.CounterSignature == nil {
			return errors.New("missing timestamp on vendor file")
		}
	}
	return nil
}

func checkOutput(filename, format, pin string, added, original []byte) error {
	f, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer f.Close()
	var sig pkcs9.TimestampedSignature
	switch format {
	case "pe":
		images, err := ac.VerifyPE(f, false)
		if err != nil {
			return err
		}
		if len(images) != 1 {
			return errors.New("unexpected PE signature count")
		}
		sig = images[0].TimestampedSignature
	case "msi":
		m, err := ac.VerifyMSI(f, false)
		if err != nil {
			return err
		}
		sig = m.TimestampedSignature
	case "cab":
		m, err := ac.VerifyCab(f, false)
		if err != nil {
			return err
		}
		sig = m.TimestampedSignature
	}
	if sig.CounterSignature == nil {
		return errors.New("missing timestamp")
	}
	if original != nil {
		if !bytes.Equal(original, sig.SignerInfo.EncryptedDigest) {
			return errors.New("primary signature changed")
		}
		var inner asn1.RawValue
		if err := sig.SignerInfo.UnauthenticatedAttributes.GetOne(nested, &inner); err != nil {
			return err
		}
		if !bytes.Equal(inner.FullBytes, added) {
			return errors.New("nested signature changed")
		}
		doc, err := pkcs7.Unmarshal(added)
		if err != nil {
			return err
		}
		v, err := doc.Content.Verify(nil, false)
		if err != nil {
			return err
		}
		sig, err = pkcs9.VerifyOptionalTimestamp(v)
		if err != nil {
			return err
		}
	}
	if sig.CounterSignature == nil || wire.Pin(sig.Certificate) != pin {
		return errors.New("wrong output signer or missing timestamp")
	}
	return nil
}

func (c Client) File(ctx context.Context, name string, appendMode bool) error {
	format := Format(name)
	if format == "" || (appendMode && format != "pe") {
		return errors.New("unsupported file or append mode")
	}
	fileInfo, err := os.Lstat(name)
	if err != nil {
		return err
	}
	if !fileInfo.Mode().IsRegular() {
		return errors.New("input must be a regular file")
	}
	dir, err := os.MkdirTemp(filepath.Dir(name), ".codesign-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	output := filepath.Join(dir, filepath.Base(name))
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	var first *pkcs7.ContentInfoSignedData
	if appendMode {
		first, err = primary(f, c.Profile.Primary)
		if err == nil {
			err = platformVerify(ctx, name)
		}
	} else {
		err = unsigned(f, format)
	}
	if err != nil {
		return err
	}
	digest, write, err := prepare(f, output, format)
	if err != nil {
		return err
	}
	raw, err := c.Sign(ctx, format, digest)
	if err != nil {
		return err
	}
	doc, err := verifyResponse(raw, format, c.Profile.Signer, digest)
	if err != nil {
		return err
	}
	stamped, err := stamp(ctx, c.Profile.TSA, doc)
	if err != nil {
		return fmt.Errorf("timestamp: %w", err)
	}
	var original []byte
	encoded := stamped
	if first != nil {
		si := &first.Content.SignerInfos[0]
		original = si.EncryptedDigest
		si.RawContent = nil
		if err = si.UnauthenticatedAttributes.Add(nested, asn1.RawValue{FullBytes: stamped}); err != nil {
			return err
		}
		encoded, err = first.Marshal()
		if err != nil {
			return err
		}
	}
	if err = write(encoded); err != nil {
		return err
	}
	// Relic closes the input during PE/CAB rewrites. The MSI copy leaves
	// it open. In either case, release it before replacing the Windows file.
	if err = f.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
		return err
	}
	if err = checkOutput(output, format, c.Profile.Signer, stamped, original); err != nil {
		return err
	}
	if err = platformVerify(ctx, output); err != nil {
		return err
	}
	now, err := os.Lstat(name)
	if err != nil || !os.SameFile(fileInfo, now) || now.Size() != fileInfo.Size() || !now.ModTime().Equal(fileInfo.ModTime()) {
		return errors.New("source changed during signing")
	}
	if err = os.Chmod(output, fileInfo.Mode().Perm()); err != nil {
		return err
	}
	return os.Rename(output, name)
}
