package client

import (
	"bytes"
	"github.com/rwv/remote-codesign/internal/wire"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestFailover(t *testing.T) {
	for _, status := range []int{400, 401, 403, 409, 429, 500, 502, 503, 504, 522, 523, 524} {
		data := []byte("the exact same encrypted body")
		var fallback atomic.Int32
		first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if !bytes.Equal(body, data) || r.Header.Get("Authorization") != "" {
				t.Error("changed request or exposed credential")
			}
			w.WriteHeader(status)
		}))
		second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fallback.Add(1)
			body, _ := io.ReadAll(r.Body)
			if !bytes.Equal(data, body) {
				t.Error("changed ciphertext")
			}
			w.Write([]byte("ok"))
		}))
		c := Client{Profile: wire.Profile{Routes: []wire.Route{{Name: "a", URL: first.URL + "/v1/sign"}, {Name: "b", URL: second.URL + "/v1/sign"}}}}
		reply, err := c.send(t.Context(), data)
		if status >= 502 {
			if err != nil || string(reply) != "ok" || fallback.Load() != 1 {
				t.Fatalf("gateway %d did not retry", status)
			}
		} else if err == nil || fallback.Load() != 0 {
			t.Fatalf("retried a refusal: %d", status)
		}
		fallback.Store(0)
		c.Route = "a"
		if _, err = c.send(t.Context(), data); err == nil || fallback.Load() != 0 {
			t.Fatal("overrode explicit route")
		}
		first.Close()
		second.Close()
	}
}
