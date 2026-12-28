package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestWorkflowAuthorization(t *testing.T) {
	rule := Rule{Repository: "sample/app", RepositoryID: "101", OwnerID: "22", Environment: "signing", Workflow: "release.yml", Tags: []string{"v*.*.*"}, Dispatch: []string{"main"}}
	c := Claims{Repo: rule.Repository, RepoID: "101", OwnerID: "22", Environment: "signing", Runner: "github-hosted", Ref: "refs/tags/v1.2.3", RefType: "tag", Event: "push"}
	c.Workflow = c.Repo + "/.github/workflows/release.yml@" + c.Ref
	if !rule.Allows(&c) {
		t.Fatal("tag rejected")
	}
	for name, mutate := range map[string]func(*Claims){
		"different ID":      func(cl *Claims) { cl.RepoID = "202" },
		"different owner":   func(cl *Claims) { cl.OwnerID = "23" },
		"wrong environment": func(cl *Claims) { cl.Environment = "other" },
		"fork":              func(cl *Claims) { cl.Repo = "fork/app" },
		"wrong event":       func(cl *Claims) { cl.Event = "pull_request_target" },
		"runner":            func(cl *Claims) { cl.Runner = "self-hosted" },
		"workflow":          func(cl *Claims) { cl.Workflow = "sample/app/.github/workflows/other.yml@" + cl.Ref },
		"indirect":          func(cl *Claims) { cl.Job = "other/repo/.github/workflows/test.yml@main" },
		"wrong tag": func(cl *Claims) {
			cl.Ref = "refs/tags/nightly"
			cl.Workflow = c.Repo + "/.github/workflows/release.yml@" + cl.Ref
		},
	} {
		x := c
		mutate(&x)
		if rule.Allows(&x) {
			t.Errorf("authorized %s", name)
		}
	}
	c.Ref = "refs/heads/main"
	c.RefType = "branch"
	c.Workflow = c.Repo + "/.github/workflows/release.yml@" + c.Ref
	if rule.Allows(&c) {
		t.Fatal("ordinary branch push")
	}
	c.Event = "workflow_dispatch"
	if !rule.Allows(&c) {
		t.Fatal("manual main rejected")
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c.RegisteredClaims = jwt.RegisteredClaims{Issuer: Issuer, ID: "fixture", Audience: jwt.ClaimStrings{"bound"}, ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)), IssuedAt: jwt.NewNumericDate(now)}
	c.RunID = "7"
	cache := Cache{keys: map[string]*rsa.PublicKey{"fixture": &key.PublicKey}, until: now.Add(time.Minute), next: now.Add(time.Minute), last: now}
	verify := func(aud string) error {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, &c)
		tok.Header["kid"] = "fixture"
		raw, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		_, err = cache.Verify(context.Background(), raw, aud, []Rule{rule})
		return err
	}
	if err := verify("bound"); err != nil {
		t.Fatal(err)
	}
	if verify("another-manifest") == nil {
		t.Fatal("wrong audience")
	}
	c.IssuedAt = jwt.NewNumericDate(now.Add(3 * time.Second))
	if err := verify("bound"); err != nil {
		t.Fatalf("normal issuer clock skew rejected: %v", err)
	}
	c.IssuedAt = jwt.NewNumericDate(now.Add(30 * time.Second))
	if verify("bound") == nil {
		t.Fatal("accepted an assertion from too far in the future")
	}
	c.IssuedAt = jwt.NewNumericDate(now.Add(-time.Minute))
	c.ExpiresAt = jwt.NewNumericDate(now.Add(-time.Second))
	if verify("bound") == nil {
		t.Fatal("expired credential")
	}
	cache.until = now.Add(-time.Second)
	if _, err = cache.key(context.Background(), "fixture"); err == nil {
		t.Fatal("stale JWKS")
	}
}

func TestCacheLifetime(t *testing.T) {
	for value, seconds := range map[string]int{"public, max-age=3600, must-revalidate": 3580, "max-age=120": 100, "no-cache": 0, "no-store": 0, "max-age=0": 0, "max-age=7200": 3580} {
		h := http.Header{"Cache-Control": []string{value}, "Age": []string{"20"}}
		if lifetime(h) != time.Duration(seconds)*time.Second {
			t.Fatal(value)
		}
	}
}
