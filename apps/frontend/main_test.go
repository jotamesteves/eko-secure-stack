package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const tok = "frontend-test-token-0123456789-abcdefgh" // gitleaks:allow (test fixture)

func setup(t *testing.T) (http.Handler, *string) {
	t.Helper()
	var gotAuth string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	t.Cleanup(api.Close)
	u, _ := url.Parse(api.URL)
	h, err := newHandler(u, tok, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return h, &gotAuth
}

func TestProxyInjectsTokenAndDropsClientAuth(t *testing.T) {
	h, gotAuth := setup(t)
	req := httptest.NewRequest("GET", "/api/v1/notes", nil)
	req.Header.Set("Authorization", "Bearer attacker")
	req.Header.Set("Cookie", "a=b")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("want 200, got %d", rec.Code)
	}
	if *gotAuth != "Bearer "+tok {
		t.Fatalf("upstream got wrong Authorization header")
	}
	if n := len(rec.Header().Values("Content-Security-Policy")); n != 1 {
		t.Fatalf("want exactly one CSP header, got %d", n)
	}
}

func TestStaticHasSecurityHeaders(t *testing.T) {
	h, _ := setup(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "<html") {
		t.Fatalf("index not served: %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("missing CSP")
	}
}

func TestMethodsAndCrossSite(t *testing.T) {
	h, _ := setup(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("DELETE", "/api/v1/notes", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE: want 405, got %d", rec.Code)
	}
	req := httptest.NewRequest("POST", "/api/v1/notes", strings.NewReader(`{}`))
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST: want 403, got %d", rec.Code)
	}
}

func TestRateLimit(t *testing.T) {
	h, _ := setup(t)
	var last int
	for i := 0; i <= postsPerMin; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/notes", strings.NewReader(`{}`)))
		last = rec.Code
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("want 429 after %d posts, got %d", postsPerMin, last)
	}
}

func TestLogSafeStripsLineBreaks(t *testing.T) {
	if got := logSafe("/a\r\n{\"forged\":true}\n"); got != "/a{\"forged\":true}" {
		t.Fatalf("logSafe left line breaks: %q", got)
	}
}
