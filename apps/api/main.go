// Command api is the API layer of eko-secure-stack.
//
// Security controls (see SECURITY.md for the OWASP mapping):
//   - Bearer token required on every /api/ route; only /healthz and /readyz are public.
//   - Strict input validation (UUIDs, lengths, pagination caps, unknown JSON fields rejected).
//   - Parameterized SQL only (store_pg.go).
//   - Errors return {statusCode, message, requestId}; details go to server logs only.
//   - Structured JSON logs without bodies, tokens or Authorization headers.
//   - Server timeouts, body size limits and graceful shutdown.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const (
	maxRequestBytes = 4 << 10 // 4 KiB is plenty for a note
	maxTitleRunes   = 120
	maxBodyRunes    = 2000
	defaultLimit    = 20
	maxLimit        = 100
	maxOffset       = 10000
)

var (
	uuidRe      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	requestIDRe = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)
	identRe     = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
	errNotFound = errors.New("not found")
)

type note struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"createdAt"`
}

// noteStore is implemented by the Postgres store and by a fake in tests.
type noteStore interface {
	List(ctx context.Context, limit, offset int) ([]note, error)
	Get(ctx context.Context, id string) (note, error)
	Create(ctx context.Context, title, body string) (note, error)
	Ping(ctx context.Context) error
}

type server struct {
	store     noteStore
	tokenHash [32]byte
	log       *slog.Logger
}

func main() {
	healthcheck := flag.Bool("healthcheck", false, "probe the local /healthz endpoint and exit (used by HEALTHCHECK; distroless has no curl)")
	readycheck := flag.Bool("readycheck", false, "probe the local /readyz endpoint and exit (exec readiness probe)")
	flag.Parse()

	addr := getenv("API_ADDR", ":8080")
	switch {
	case *healthcheck:
		os.Exit(probe(addr, "/healthz"))
	case *readycheck:
		os.Exit(probe(addr, "/readyz"))
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(addr, logger); err != nil {
		logger.Error("fatal", "error", err.Error())
		os.Exit(1)
	}
}

func run(addr string, logger *slog.Logger) error {
	token, err := readSecret(getenv("API_TOKEN_FILE", "/run/secrets/api_token"))
	if err != nil {
		return fmt.Errorf("api token: %w", err)
	}
	if len(token) < 32 {
		return errors.New("api token must be at least 32 characters")
	}
	dsn, err := databaseURL()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, err := newPGStore(ctx, dsn)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer store.Close()

	s := &server{store: store, tokenHash: sha256.Sum256(token), log: logger}
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", addr, "version", version)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		logger.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
	return nil
}

// databaseURL builds the DSN from individual settings so the password never
// has to live in an environment variable: it is read from a mounted secret file.
func databaseURL() (string, error) {
	pw, err := readSecret(getenv("DB_PASSWORD_FILE", "/run/secrets/app_db_password"))
	if err != nil {
		return "", fmt.Errorf("db password: %w", err)
	}
	user := getenv("DB_USER", "app_rw")
	name := getenv("DB_NAME", "eko")
	if !identRe.MatchString(user) || !identRe.MatchString(name) {
		return "", errors.New("DB_USER and DB_NAME must be simple lowercase identifiers")
	}
	sslmode := getenv("DB_SSLMODE", "prefer")
	switch sslmode {
	case "disable", "prefer", "require", "verify-ca", "verify-full":
	default:
		return "", errors.New("invalid DB_SSLMODE")
	}
	port := getenv("DB_PORT", "5432")
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return "", errors.New("invalid DB_PORT")
	}
	q := url.Values{}
	q.Set("sslmode", sslmode)
	q.Set("pool_max_conns", "10")
	q.Set("connect_timeout", "5")
	u := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(user, string(pw)),
		Host:     net.JoinHostPort(getenv("DB_HOST", "db"), port),
		Path:     "/" + name,
		RawQuery: q.Encode(),
	}
	return u.String(), nil
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	// Public, explicitly whitelisted.
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /readyz", s.readyz)
	// Everything under /api/ requires the bearer token.
	api := http.NewServeMux()
	api.HandleFunc("GET /api/v1/version", s.getVersion)
	api.HandleFunc("GET /api/v1/notes", s.listNotes)
	api.HandleFunc("POST /api/v1/notes", s.createNote)
	api.HandleFunc("GET /api/v1/notes/{id}", s.getNote)
	mux.Handle("/api/", s.requireToken(api))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.writeError(w, r, http.StatusNotFound, "not found")
	})
	return s.requestID(s.securityHeaders(s.recoverer(s.accessLog(mux))))
}

// ---------- handlers ----------

func (s *server) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		s.log.Warn("readiness failed", "requestId", reqID(r), "error", err.Error())
		s.writeError(w, r, http.StatusServiceUnavailable, "not ready")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *server) getVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"version": version})
}

func (s *server) listNotes(w http.ResponseWriter, r *http.Request) {
	limit, err := intParam(r, "limit", defaultLimit, 1, maxLimit)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	offset, err := intParam(r, "offset", 0, 0, maxOffset)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	notes, err := s.store.List(r.Context(), limit, offset)
	if err != nil {
		s.internalError(w, r, "list notes", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": notes, "limit": limit, "offset": offset})
}

func (s *server) getNote(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !uuidRe.MatchString(id) {
		s.writeError(w, r, http.StatusBadRequest, "id must be a UUID")
		return
	}
	n, err := s.store.Get(r.Context(), strings.ToLower(id))
	if errors.Is(err, errNotFound) {
		s.writeError(w, r, http.StatusNotFound, "note not found")
		return
	}
	if err != nil {
		s.internalError(w, r, "get note", err)
		return
	}
	writeJSON(w, http.StatusOK, n)
}

type createNoteRequest struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

func (s *server) createNote(w http.ResponseWriter, r *http.Request) {
	ct := r.Header.Get("Content-Type")
	if ct != "application/json" && !strings.HasPrefix(ct, "application/json;") {
		s.writeError(w, r, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req createNoteRequest
	if err := dec.Decode(&req); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			s.writeError(w, r, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		s.writeError(w, r, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		s.writeError(w, r, http.StatusBadRequest, "body must contain a single JSON object")
		return
	}
	title := strings.TrimSpace(req.Title)
	body := strings.TrimSpace(req.Body)
	if msg := validateText("title", title, 1, maxTitleRunes, false); msg != "" {
		s.writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	if msg := validateText("body", body, 0, maxBodyRunes, true); msg != "" {
		s.writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	n, err := s.store.Create(r.Context(), title, body)
	if err != nil {
		s.internalError(w, r, "create note", err)
		return
	}
	s.log.Info("note created", "requestId", reqID(r), "noteId", n.ID)
	writeJSON(w, http.StatusCreated, n)
}

// ---------- validation ----------

func validateText(field, v string, minRunes, maxRunes int, multiline bool) string {
	if !utf8.ValidString(v) {
		return field + " must be valid UTF-8"
	}
	n := utf8.RuneCountInString(v)
	if n < minRunes || n > maxRunes {
		return fmt.Sprintf("%s must be between %d and %d characters", field, minRunes, maxRunes)
	}
	for _, c := range v {
		if unicode.IsControl(c) && !(multiline && (c == '\n' || c == '\t' || c == '\r')) {
			return field + " contains control characters"
		}
	}
	return ""
}

func intParam(r *http.Request, name string, def, lo, hi int) (int, error) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return def, nil
	}
	if len(raw) > 6 {
		return 0, fmt.Errorf("%s out of range", name)
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < lo || v > hi {
		return 0, fmt.Errorf("%s must be an integer between %d and %d", name, lo, hi)
	}
	return v, nil
}

// ---------- middleware ----------

type ctxKey struct{}

// logSafe strips CR/LF from request-derived values before logging. The JSON
// handler already escapes them; this keeps logs single-line even if the handler
// ever changes (CWE-117, log injection).
func logSafe(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\n", ""), "\r", "")
}

func reqID(r *http.Request) string {
	if v, ok := r.Context().Value(ctxKey{}).(string); ok {
		return v
	}
	return ""
}

func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "unknown-request"
	}
	return hex.EncodeToString(b)
}

func (s *server) requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-Id")
		if !requestIDRe.MatchString(id) {
			id = newID()
		}
		w.Header().Set("X-Request-Id", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, id)))
	})
}

func (s *server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func (s *server) requireToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, prefix) {
			s.log.Warn("auth failed", "requestId", reqID(r), "reason", "missing bearer token", "remote", remoteIP(r), "path", logSafe(r.URL.Path))
			s.writeError(w, r, http.StatusUnauthorized, "unauthorized")
			return
		}
		got := sha256.Sum256([]byte(strings.TrimPrefix(auth, prefix)))
		if subtle.ConstantTimeCompare(got[:], s.tokenHash[:]) != 1 {
			s.log.Warn("auth failed", "requestId", reqID(r), "reason", "invalid token", "remote", remoteIP(r), "path", logSafe(r.URL.Path))
			s.writeError(w, r, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				s.log.Error("panic", "requestId", reqID(r), "panic", fmt.Sprint(v))
				s.writeError(w, r, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (s *server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			return // probes would flood the log
		}
		// Path only, never the query string, headers or bodies.
		s.log.Info("request",
			"requestId", reqID(r),
			"method", r.Method,
			"path", logSafe(r.URL.Path),
			"status", rec.status,
			"durationMs", time.Since(start).Milliseconds(),
			"remote", remoteIP(r),
		)
	})
}

// ---------- helpers ----------

func (s *server) internalError(w http.ResponseWriter, r *http.Request, op string, err error) {
	s.log.Error(op+" failed", "requestId", reqID(r), "error", err.Error())
	s.writeError(w, r, http.StatusInternalServerError, "internal error")
}

func (s *server) writeError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	writeJSON(w, status, map[string]any{"statusCode": status, "message": msg, "requestId": reqID(r)})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	return host
}

func getenv(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func readSecret(path string) ([]byte, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- path comes from operator config, not user input
	if err != nil {
		return nil, err
	}
	b = []byte(strings.TrimSpace(string(b)))
	if len(b) == 0 {
		return nil, errors.New("secret file is empty")
	}
	return b, nil
}

func probe(addr, path string) int {
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		port = "8080"
	}
	c := http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get("http://127.0.0.1:" + port + path)
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
