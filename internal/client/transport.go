package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/rwv/remote-codesign/internal/wire"
)

type Client struct {
	Profile wire.Profile
	SSH     string
	Route   string
}

func (c Client) Validate() error {
	p := c.Profile
	if p.Service == "" || !wire.ValidHex(p.Signer, 32) || p.TSA == "" {
		return errors.New("incomplete profile")
	}
	if p.Primary != "" && (!wire.ValidHex(p.Primary, 32) || p.Primary == p.Signer) {
		return errors.New("expected a distinct primary signer")
	}
	if _, err := age.ParseHybridRecipient(p.Recipient); err != nil {
		return errors.New("invalid hybrid recipient")
	}
	if c.SSH != "" {
		if !regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.@-]*$").MatchString(c.SSH) {
			return errors.New("invalid SSH host alias")
		}
		return nil
	}
	seen := map[string]bool{}
	for _, r := range p.Routes {
		u, err := url.Parse(r.URL)
		if err != nil || u.Hostname() == "" || u.Path != "/v1/sign" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
			!(u.Scheme == "https" || (u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())) {
			return errors.New("expected an HTTPS /v1/sign URL or literal loopback")
		}
		if r.Name == "" || r.Name == "auto" || seen[r.Name] {
			return errors.New("route names must be distinct")
		}
		seen[r.Name] = true
	}
	if len(seen) == 0 || (c.Route != "" && c.Route != "auto" && !seen[c.Route]) {
		return errors.New("missing route")
	}
	return nil
}

func token(ctx context.Context, aud string) (string, error) {
	target := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL")
	secret := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if secret == "" || target == "" {
		return "", errors.New("GitHub OIDC unavailable: grant this job id-token: write")
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.User != nil || !strings.HasSuffix(u.Hostname(), ".actions.githubusercontent.com") {
		return "", errors.New("invalid GitHub token endpoint")
	}
	q := u.Query()
	q.Set("audience", aud)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return "", errors.New("invalid GitHub token request")
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	res, err := wire.HTTP(15 * time.Second).Do(req)
	if err != nil {
		return "", errors.New("GitHub OIDC request failed")
	}
	defer res.Body.Close()
	var out struct{ Value string }
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&out) != nil || out.Value == "" {
		return "", fmt.Errorf("GitHub OIDC unavailable (HTTP %d)", res.StatusCode)
	}
	return out.Value, nil
}

func (c Client) send(ctx context.Context, body []byte) ([]byte, error) {
	if c.SSH != "" {
		cmd := exec.CommandContext(ctx, "ssh", "-T", "-o", "BatchMode=yes", "--", c.SSH, "codesign", "stdio")
		cmd.Stdin = bytes.NewReader(body)
		cmd.Stderr = os.Stderr
		return cmd.Output()
	}
	var last error
	for _, r := range c.Profile.Routes {
		if c.Route != "" && c.Route != "auto" && c.Route != r.Name {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, "POST", r.URL, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		res, err := wire.HTTP(35 * time.Second).Do(req)
		if err != nil {
			last = err
			log.Printf("route %q unavailable", r.Name)
			continue
		}
		data, readErr := wire.Read(res.Body, wire.Limit)
		res.Body.Close()
		switch res.StatusCode {
		case 200:
			if readErr == nil {
				return data, nil
			}
			last = readErr
		case 502, 503, 504, 522, 523, 524:
			last = fmt.Errorf("gateway HTTP %d", res.StatusCode)
		default:
			return nil, fmt.Errorf("signer refused request on %q (HTTP %d)", r.Name, res.StatusCode)
		}
		log.Printf("route %q unavailable", r.Name)
	}
	return nil, fmt.Errorf("no response from signer: %w", last)
}

func (c Client) Sign(ctx context.Context, format string, digest []byte) ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	reply, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, err
	}
	id := make([]byte, 16)
	if _, err = rand.Read(id); err != nil {
		return nil, err
	}
	m := wire.Manifest{Version: 1, Service: c.Profile.Service, ID: hex.EncodeToString(id), Format: format,
		Digest: hex.EncodeToString(digest), ReplyTo: reply.Recipient().String()}
	data, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	req := wire.Request{Manifest: data}
	aud := wire.Audience(data)
	if c.SSH == "" {
		req.Token, err = token(ctx, aud)
		if err != nil {
			return nil, err
		}
	}
	recipient, err := age.ParseHybridRecipient(c.Profile.Recipient)
	if err != nil {
		return nil, err
	}
	encrypted, err := wire.Seal(recipient, req)
	if err != nil {
		return nil, err
	}
	log.Printf("request %s (%s, %d encrypted bytes)", m.ID, format, len(encrypted))
	ciphertext, err := c.send(ctx, encrypted)
	if err != nil {
		return nil, err
	}
	var out wire.Response
	if err = wire.Open(reply, ciphertext, &out); err != nil {
		return nil, errors.New("invalid encrypted reply")
	}
	if out.Audience != aud {
		return nil, errors.New("reply does not match request")
	}
	return out.Signature, nil
}

// Stdio is intended as the remote SSH command. The Unix socket is private to
// the local signing account and its administrators.
func Stdio(ctx context.Context, socket string) error {
	body, err := wire.Read(os.Stdin, wire.Limit)
	if err != nil {
		return err
	}
	hc := wire.HTTP(time.Minute)
	hc.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", socket)
	}}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://localhost/v1/sign", bytes.NewReader(body))
	if err != nil {
		return err
	}
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("local service returned %d", res.StatusCode)
	}
	_, err = io.Copy(os.Stdout, io.LimitReader(res.Body, wire.Limit))
	return err
}
