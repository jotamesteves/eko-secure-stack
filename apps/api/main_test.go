package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeStore struct{ notes []note }

func (f *fakeStore) List(_ context.Context, limit, offset int) ([]note, error) {
	if offset >= len(f.notes) {
		return []note{}, nil
	}
	end := min(offset+limit, len(f.notes))
	return f.notes[offset:end], nil
}

func (f *fakeStore) Get(_ context.Context, id string) (note, error) {
	for _, n := range f.notes {
		if n.ID == id {
			return n, nil
		}
	}
	return note{}, errNotFound
}

func (f *fakeStore) Create(_ context.Context, title, body string) (note, error) {
	n := note{ID: "3f2504e0-4f89-41d3-9a0c-0305e82c3301", Title: title, Body: body, CreatedAt: time.Now()}
	f.notes = append(f.notes, n)
	return n, nil
}

func (f *fakeStore) Ping(context.Context) error { return nil }

const testToken = "test-token-0123456789-abcdefghijklmnop" // gitleaks:allow (test fixture)

func newTestServer() http.Handler {
	s := &server{
		store:     &fakeStore{},
		tokenHash: sha256.Sum256([]byte(testToken)),
		log:       slog.New(slog.NewJSONHandler(io.Discard, nil)),
	}
	return s.routes()
}

func do(t *testing.T, h http.Handler, method, path, body, token string) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, r)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAuthRequired(t *testing.T) {
	h := newTestServer()
	for _, tc := range []struct{ token string }{{""}, {"wrong-token"}} {
		rec := do(t, h, "GET", "/api/v1/notes", "", tc.token)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("token %q: want 401, got %d", tc.token, rec.Code)
		}
	}
	if rec := do(t, h, "GET", "/healthz", "", ""); rec.Code != http.StatusOK {
		t.Fatalf("healthz must be public, got %d", rec.Code)
	}
}

func TestErrorShape(t *testing.T) {
	rec := do(t, newTestServer(), "GET", "/api/v1/notes/not-a-uuid", "", testToken)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("want 400, got %d", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body) != 3 || body["statusCode"] == nil || body["message"] == nil || body["requestId"] == nil {
		t.Fatalf("error body must be {statusCode,message,requestId}, got %v", body)
	}
}

func TestCreateValidation(t *testing.T) {
	h := newTestServer()
	cases := map[string]struct {
		body string
		want int
	}{
		"ok":            {`{"title":"hola","body":"mundo"}`, http.StatusCreated},
		"empty title":   {`{"title":"   ","body":"x"}`, http.StatusBadRequest},
		"long title":    {`{"title":"` + strings.Repeat("a", 121) + `"}`, http.StatusBadRequest},
		"unknown field": {`{"title":"a","admin":true}`, http.StatusBadRequest},
		"two objects":   {`{"title":"a"}{"title":"b"}`, http.StatusBadRequest},
		"control char":  {`{"title":"a\u0000b"}`, http.StatusBadRequest},
		"too big":       {`{"title":"a","body":"` + strings.Repeat("b", 5000) + `"}`, http.StatusRequestEntityTooLarge},
	}
	for name, tc := range cases {
		if rec := do(t, h, "POST", "/api/v1/notes", tc.body, testToken); rec.Code != tc.want {
			t.Errorf("%s: want %d, got %d (%s)", name, tc.want, rec.Code, rec.Body.String())
		}
	}
}

func TestPaginationLimits(t *testing.T) {
	h := newTestServer()
	for path, want := range map[string]int{
		"/api/v1/notes?limit=100":    http.StatusOK,
		"/api/v1/notes?limit=101":    http.StatusBadRequest,
		"/api/v1/notes?limit=-1":     http.StatusBadRequest,
		"/api/v1/notes?offset=abc":   http.StatusBadRequest,
		"/api/v1/notes?offset=99999": http.StatusBadRequest,
	} {
		if rec := do(t, h, "GET", path, "", testToken); rec.Code != want {
			t.Errorf("%s: want %d, got %d", path, want, rec.Code)
		}
	}
}

func TestSecurityHeaders(t *testing.T) {
	rec := do(t, newTestServer(), "GET", "/healthz", "", "")
	for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "X-Request-Id"} {
		if rec.Header().Get(h) == "" {
			t.Errorf("missing header %s", h)
		}
	}
}

func TestLogSafeStripsLineBreaks(t *testing.T) {
	if got := logSafe("/a\r\n{\"forged\":true}\n"); got != "/a{\"forged\":true}" {
		t.Fatalf("logSafe left line breaks: %q", got)
	}
}
