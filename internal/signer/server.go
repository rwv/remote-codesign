package signer

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"filippo.io/age"
	"github.com/rwv/remote-codesign/internal/oidc"
	"github.com/rwv/remote-codesign/internal/wire"
)

type Config struct {
	Service string      `toml:"service_id"`
	Listen  string      `toml:"listen"`
	State   string      `toml:"state_dir"`
	Socket  string      `toml:"admin_socket"`
	Pin     string      `toml:"signer_spki_sha256"`
	Chain   string      `toml:"intermediates"`
	Formats []string    `toml:"formats"`
	Rules   []oidc.Rule `toml:"github"`
}

type Server struct {
	Config   Config
	Identity *age.HybridIdentity
	Device   Device
	Keys     oidc.Cache
	mu       sync.Mutex
	failed   bool
}

func (s *Server) Init() error {
	c := s.Config
	if c.Service == "" || c.Listen == "" || c.State == "" || len(c.Formats) == 0 || s.Identity == nil ||
		!wire.ValidHex(c.Pin, 32) {
		return errors.New("incomplete config")
	}
	for _, f := range c.Formats {
		if !slices.Contains([]string{"pe", "msi", "cab"}, f) {
			return errors.New("unknown format")
		}
	}
	for _, r := range c.Rules {
		if err := r.Validate(); err != nil {
			return err
		}
	}
	if err := s.Device.Validate(c.Pin); err != nil {
		return err
	}
	s.Keys.State = c.State
	return os.MkdirAll(c.State, 0700)
}

// One daemon owns this directory. A synced reservation is never silently
// cleared after a crash. If completion is uncertain an operator must inspect it.
func reserve(dir, name string, body []byte) error {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Write(body); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	return syncDir(dir)
}

func (s *Server) issue(ctx context.Context, m wire.Manifest, aud, actor string, dst *age.HybridRecipient) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := s.Config.State
	key := m.ID + ".request"
	answer := m.ID + ".age"
	if stored, err := os.ReadFile(filepath.Join(dir, key)); err == nil {
		if !bytes.Equal(stored, []byte(aud)) {
			return nil, errors.New("request ID reused with different content")
		}
		b, err := os.ReadFile(filepath.Join(dir, answer))
		if err != nil {
			return nil, errors.New("indeterminate prior request")
		}
		log.Printf("replay actor=%s id=%s", actor, m.ID)
		return b, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if s.failed {
		return nil, errors.New("device unavailable, operator intervention required")
	}
	if err := s.Device.Validate(s.Config.Pin); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := reserve(dir, key, []byte(aud)); err != nil {
		return nil, err
	}
	data, err := hex.DecodeString(m.Digest)
	if err != nil {
		return nil, err
	}
	raw, err := s.Device.Sign(context.Background(), m.Format, data)
	if err != nil {
		// Never repeat PIN attempts after a signing error.
		s.failed = true
		return nil, fmt.Errorf("signing suspended: %w", err)
	}
	sealed, err := wire.Seal(dst, wire.Response{Audience: aud, Signature: raw})
	if err != nil {
		return nil, err
	}
	if err = reserve(dir, answer+".tmp", sealed); err != nil {
		return nil, err
	}
	if err = os.Rename(filepath.Join(dir, answer+".tmp"), filepath.Join(dir, answer)); err != nil {
		return nil, err
	}
	if err = syncDir(dir); err != nil {
		return nil, err
	}
	log.Printf("signed actor=%s id=%s format=%s", actor, m.ID, m.Format)
	return sealed, nil
}

// Admin runs exclusively on an owner-only Unix socket. HTTP headers, source IP
// and caller-provided identity fields never select the admin path.
func (s *Server) Handler(admin bool) http.Handler {
	limit := make(chan struct{}, 12)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != "POST" || r.URL.Path != "/v1/sign" || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		select {
		case limit <- struct{}{}:
			defer func() { <-limit }()
		default:
			w.WriteHeader(429)
			return
		}
		var req wire.Request
		b, err := wire.Read(r.Body, wire.Limit)
		if err != nil || wire.Open(s.Identity, b, &req) != nil {
			w.WriteHeader(400)
			return
		}
		m, err := req.Parse(s.Config.Service)
		if err != nil || !slices.Contains(s.Config.Formats, m.Format) {
			w.WriteHeader(400)
			return
		}
		dst, err := age.ParseHybridRecipient(m.ReplyTo)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		aud := wire.Audience(req.Manifest)
		actor := "local-admin"
		if !admin {
			c, err := s.Keys.Verify(r.Context(), req.Token, aud, s.Config.Rules)
			if err != nil {
				log.Printf("denied id=%s: %v", m.ID, err)
				w.WriteHeader(403)
				return
			}
			actor = c.Repo + "/actions/runs/" + c.RunID
		}
		result, err := s.issue(r.Context(), m, aud, actor, dst)
		if err != nil {
			log.Printf("failed id=%s: %v", m.ID, err)
			w.WriteHeader(409)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.Copy(w, bytes.NewReader(result))
	})
}

func HTTPServer(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 8192}
}
