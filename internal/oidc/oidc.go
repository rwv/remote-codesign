// Package oidc binds GitHub's assertion to the exact encrypted manifest.
package oidc

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/rwv/remote-codesign/internal/wire"
)

const Issuer = "https://token.actions.githubusercontent.com"

type Rule struct {
	Repository   string   `toml:"repository"`
	RepositoryID string   `toml:"repository_id"`
	OwnerID      string   `toml:"repository_owner_id"`
	Environment  string   `toml:"environment"`
	Workflow     string   `toml:"workflow"`
	Tags         []string `toml:"allow_tags"`
	Dispatch     []string `toml:"allow_dispatch"`
}

func (r Rule) Validate() error {
	if r.Repository == "" || r.RepositoryID == "" || r.OwnerID == "" || r.Environment == "" || r.Workflow == "" ||
		path.Base(r.Workflow) != r.Workflow || len(r.Tags)+len(r.Dispatch) == 0 {
		return errors.New("incomplete GitHub rule")
	}
	for _, g := range r.Tags {
		if _, err := path.Match(g, ""); err != nil {
			return err
		}
	}
	return nil
}

type Claims struct {
	jwt.RegisteredClaims
	Repo        string `json:"repository"`
	RepoID      string `json:"repository_id"`
	OwnerID     string `json:"repository_owner_id"`
	Environment string `json:"environment"`
	Workflow    string `json:"workflow_ref"`
	Job         string `json:"job_workflow_ref"`
	Event       string `json:"event_name"`
	Ref         string `json:"ref"`
	RefType     string `json:"ref_type"`
	Runner      string `json:"runner_environment"`
	RunID       string `json:"run_id"`
}

func (r Rule) Allows(c *Claims) bool {
	if c.Repo != r.Repository || c.RepoID != r.RepositoryID || c.OwnerID != r.OwnerID || c.Environment != r.Environment ||
		c.Runner != "github-hosted" || c.Workflow != c.Repo+"/.github/workflows/"+r.Workflow+"@"+c.Ref ||
		(c.Job != "" && c.Job != c.Workflow) {
		return false
	}
	if c.Event == "push" && c.RefType == "tag" && strings.HasPrefix(c.Ref, "refs/tags/") {
		for _, g := range r.Tags {
			if ok, _ := path.Match(g, strings.TrimPrefix(c.Ref, "refs/tags/")); ok {
				return true
			}
		}
	}
	return c.Event == "workflow_dispatch" && c.RefType == "branch" && strings.HasPrefix(c.Ref, "refs/heads/") && slices.Contains(r.Dispatch, strings.TrimPrefix(c.Ref, "refs/heads/"))
}

type Cache struct {
	mu                sync.Mutex
	State             string
	keys              map[string]*rsa.PublicKey
	until, next, last time.Time
}
type snapshot struct {
	Body    json.RawMessage
	Expires time.Time
}

func parseKeys(raw []byte) (map[string]*rsa.PublicKey, error) {
	var doc struct {
		Keys []struct{ Kty, Kid, Use, Alg, N, E string }
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	result := make(map[string]*rsa.PublicKey)
	for _, j := range doc.Keys {
		if j.Kty != "RSA" || j.Kid == "" || (j.Use != "" && j.Use != "sig") || (j.Alg != "" && j.Alg != "RS256") {
			continue
		}
		n, e1 := base64.RawURLEncoding.DecodeString(j.N)
		e, e2 := base64.RawURLEncoding.DecodeString(j.E)
		if e1 != nil || e2 != nil || len(n) < 256 || len(e) > 4 {
			return nil, errors.New("bad GitHub JWK")
		}
		result[j.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	if len(result) == 0 {
		return nil, errors.New("empty GitHub JWKS")
	}
	return result, nil
}

func lifetime(h http.Header) time.Duration {
	ttl := 3600
	for _, part := range strings.Split(strings.ToLower(h.Get("Cache-Control")), ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		if k == "no-store" || k == "no-cache" {
			return 0
		}
		if k == "max-age" {
			seconds, err := strconv.Atoi(v)
			if err != nil || seconds < 1 {
				return 0
			}
			ttl = min(ttl, seconds)
		}
	}
	age, _ := strconv.Atoi(h.Get("Age"))
	return time.Duration(max(0, ttl-max(0, age))) * time.Second
}

func (c *Cache) refresh(ctx context.Context, now time.Time) error {
	c.last = now
	req, err := http.NewRequestWithContext(ctx, "GET", Issuer+"/.well-known/jwks", nil)
	if err != nil {
		return err
	}
	res, err := wire.HTTP(7 * time.Second).Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("JWKS HTTP %d", res.StatusCode)
	}
	raw, err := wire.Read(res.Body, 512<<10)
	if err != nil {
		return err
	}
	keys, err := parseKeys(raw)
	if err != nil {
		return err
	}
	ttl := lifetime(res.Header)
	if ttl <= 0 {
		return errors.New("expired JWKS")
	}
	c.keys = keys
	c.until = now.Add(ttl)
	c.next = now.Add(min(ttl/2, 10*time.Minute))
	b, err := json.Marshal(snapshot{raw, c.until})
	if err != nil {
		return err
	}
	file := filepath.Join(c.State, "jwks.json")
	if err = os.WriteFile(file+".new", b, 0600); err != nil {
		return err
	}
	return os.Rename(file+".new", file)
}

func (c *Cache) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.keys == nil && c.last.IsZero() {
		b, _ := os.ReadFile(filepath.Join(c.State, "jwks.json"))
		var s snapshot
		if json.Unmarshal(b, &s) == nil && s.Expires.After(now) && s.Expires.Before(now.Add(time.Hour)) {
			c.keys, _ = parseKeys(s.Body)
			c.until = s.Expires
		}
	}
	if (c.keys[kid] == nil || !now.Before(c.next)) && now.Sub(c.last) >= 15*time.Second {
		if err := c.refresh(ctx, now); err != nil && (!time.Now().Before(c.until) || c.keys[kid] == nil) {
			return nil, err
		}
	}
	if !time.Now().Before(c.until) || c.keys[kid] == nil {
		return nil, errors.New("unknown or expired GitHub key")
	}
	return c.keys[kid], nil
}

func (c *Cache) Verify(ctx context.Context, token, audience string, rules []Rule) (*Claims, error) {
	a := new(Claims)
	parsed, err := jwt.ParseWithClaims(token, a, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" || len(kid) > 256 {
			return nil, errors.New("invalid kid")
		}
		return c.key(ctx, kid)
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithExpirationRequired(), jwt.WithIssuer(Issuer), jwt.WithAudience(audience), jwt.WithIssuedAt(), jwt.WithLeeway(15*time.Second))
	if err != nil {
		return nil, err
	}
	// Hosted runners and the issuer can be a few seconds apart. The parser's
	// leeway applies to all time claims, so enforce expiry independently.
	now := time.Now()
	if !parsed.Valid || a.ID == "" || a.IssuedAt == nil || a.ExpiresAt == nil || len(a.Audience) != 1 || a.RunID == "" ||
		!now.Before(a.ExpiresAt.Time) || !a.ExpiresAt.After(a.IssuedAt.Time) || now.Sub(a.IssuedAt.Time) > 10*time.Minute {
		return nil, errors.New("incomplete or stale assertion")
	}
	for _, rule := range rules {
		if rule.Allows(a) {
			return a, nil
		}
	}
	return nil, errors.New("no matching GitHub rule")
}
