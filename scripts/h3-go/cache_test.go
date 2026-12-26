// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

package h3test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// 🧊 HTTP/3 shares the process-wide response cache with HTTP/1.1/HTTP/2 and
// respects Admin `/cache/purge` and per-route `max_size` streaming fallback.
func TestSharedResponseCacheAcrossH3AndPurge(t *testing.T) {
	var hits atomic.Int64
	oversized := strings.Repeat("x", 64*1024)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "public, max-age=60")
		if r.URL.Path == "/chunked-big" {
			// Omit Content-Length to exercise mid-stream max_size abandonment.
			_, _ = io.WriteString(w, oversized)
			return
		}
		_, _ = fmt.Fprintf(w, "hit-%d", n)
	}))
	t.Cleanup(origin.Close)

	adminListener := must(net.Listen("tcp4", "127.0.0.1:0"))
	adminAddr := adminListener.Addr().String()
	adminListener.Close()

	route := fmt.Sprintf(`reverse_proxy %s {
  cache {
   ttl 60s
   max_size 16384
  }
 }`, origin.URL)
	f, session := startConfigured(t, route, 0, func(config string) string {
		return strings.Replace(config, "admin off", "admin "+adminAddr, 1)
	})

	getH3 := func(path string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), deadline)
		defer cancel()
		resp, err := session.request(ctx, path)
		if err != nil {
			t.Fatalf("H3 GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read H3 %s: %v", path, err)
		}
		if resp.StatusCode != 200 {
			t.Fatalf("H3 %s: status=%d body=%q", path, resp.StatusCode, body)
		}
		return string(body)
	}

	first := getH3("/shared")
	second := getH3("/shared")
	if first != second {
		t.Fatalf("second H3 request did not hit cache: first=%q second=%q", first, second)
	}

	// Cross-transport hit over HTTP/1.1 against the same listener.
	h1TLS := f.tls.Clone()
	h1TLS.NextProtos = []string{"http/1.1"}
	dialer := &net.Dialer{}
	h1Client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: h1TLS,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, f.address)
			},
		},
	}
	ctx, cancel := context.WithTimeout(t.Context(), deadline)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, session.url+"/shared", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h1Client.Do(req)
	if err != nil {
		t.Fatalf("H1 GET /shared: %v", err)
	}
	h1Body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(h1Body) != first {
		t.Fatalf("H1 did not hit H3-populated cache: h1=%q h3=%q", string(h1Body), first)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected 1 origin hit across H3+H3+H1, got %d", got)
	}

	// Purge through Admin API invalidates the entry seen by H3.
	_, port, _ := net.SplitHostPort(f.address)
	purgeBody := fmt.Sprintf(`{"host":"%s:%s","path":"/shared"}`, host, port)
	purgeReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+adminAddr+"/cache/purge", strings.NewReader(purgeBody))
	if err != nil {
		t.Fatal(err)
	}
	purgeReq.Header.Set("Content-Type", "application/json")
	purgeResp, err := http.DefaultClient.Do(purgeReq)
	if err != nil {
		t.Fatalf("purge request: %v", err)
	}
	purgePayload, _ := io.ReadAll(purgeResp.Body)
	purgeResp.Body.Close()
	if purgeResp.StatusCode != 200 || !strings.Contains(string(purgePayload), `"purged":true`) {
		t.Fatalf("purge failed: status=%d body=%s", purgeResp.StatusCode, purgePayload)
	}

	third := getH3("/shared")
	if third == first || hits.Load() != 2 {
		t.Fatalf("expected origin refetch after purge: third=%q first=%q hits=%d", third, first, hits.Load())
	}

	// Oversized chunked response streams completely without being stored.
	big1 := getH3("/chunked-big")
	big2 := getH3("/chunked-big")
	if len(big1) != len(oversized) || len(big2) != len(oversized) {
		t.Fatalf("chunked oversized body truncated: %d, %d (want %d)", len(big1), len(big2), len(oversized))
	}
	if hits.Load() != 4 {
		t.Fatalf("oversized chunked body must not be cached: hits=%d (want 4)", hits.Load())
	}
}
