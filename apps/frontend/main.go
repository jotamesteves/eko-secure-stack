// Command frontend serves the static UI and proxies /api/v1/ to the API layer.
//
// The browser never sees the API token: the frontend adds it server-side when
// proxying (backend-for-frontend pattern). The API is not published to the host.
package main

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

var version = "dev"

//go:embed static
var staticFiles embed.FS

const (
	maxProxyBody  = 8 << 10
	postsPerMin   = 30
	maxTrackedIPs = 10000
)

var requestIDRe = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; " +
	"form-action 'self'; frame-ancestors 'none'"

func main() {
	healthcheck := flag.Bool("healthcheck", false, "probe the local /healthz endpoint and exit")
	flag.Parse()
	addr := getenv("FRONTEND_ADDR", ":8080")
	if *healthcheck {
		os.Exit(probe(addr))
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(addr, logger); err != nil {
		logger.Error("fatal", "error", err.Error())
		os.Exit(1)
	}
}

func run(addr string, logger *slog.Logger) error {
	apiURL, err := url.Parse(getenv("API_URL", "http://api:8080"))
	if err != nil || (apiURL.Scheme != "http" && apiURL.Scheme != "https") || apiURL.Host == "" {
		return errors.New("API_URL must be an absolute http(s) URL")
	}
	token, err := os.ReadFile(getenv("API_TOKEN_FILE", "/run/secrets/api_token")) // #nosec G304 -- operator-provided path
	if err != nil {
		return err
	}
	tok := strings.TrimSpace(string(token))
	if len(tok) < 32 {
		return errors.New("api token must be at least 32 characters")
	}

	h, err := newHandler(apiURL, tok, logger)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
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
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	}
	return nil
}

func newHandler(apiURL *url.URL, token string, logger *slog.Logger) (http.Handler, error) {
	sub, err := fs.Sub(staticFiles, "static")
	if err != nil {
		return nil, err
	}
	lim := &limiter{max: postsPerMin, per: time.Minute, hits: map[string]*window{}}

	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(apiURL)
			// Never forward browser credentials; add the service token instead.
			pr.Out.Header.Del("Cookie")
			pr.Out.Header.Set("Authorization", "Bearer "+token)
			pr.Out.Header.Set("X-Request-Id", reqID(pr.In))
		},
		ModifyResponse: func(resp *http.Response) error {
			// The frontend owns the browser-facing security headers.
			for _, h := range []string{"Content-Security-Policy", "X-Frame-Options", "Server"} {
				resp.Header.Del(h)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logger.Error("upstream error", "requestId", reqID(r), "error", err.Error())
			writeError(w, r, http.StatusBadGateway, "upstream unavailable")
		},
		Transport: &http.Transport{
			Proxy:                 nil, // never route internal traffic through an env proxy
			DialContext:           (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
			ResponseHeaderTimeout: 10 * time.Second,
			MaxIdleConns:          50,
			IdleConnTimeout:       60 * time.Second,
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/api/v1/", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
		case http.MethodPost:
			if !sameOrigin(r) {
				writeError(w, r, http.StatusForbidden, "cross-origin request blocked")
				return
			}
			if !lim.allow(clientIP(r)) {
				w.Header().Set("Retry-After", "60")
				writeError(w, r, http.StatusTooManyRequests, "too many requests")
				return
			}
		default:
			w.Header().Set("Allow", "GET, POST")
			writeError(w, r, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if r.ContentLength > maxProxyBody {
			writeError(w, r, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxProxyBody) // also covers chunked bodies
		proxy.ServeHTTP(w, r)
	})
	files := http.FileServer(http.FS(sub))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, r, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if strings.HasSuffix(r.URL.Path, "/") && r.URL.Path != "/" {
			http.NotFound(w, r) // no directory listings
			return
		}
		files.ServeHTTP(w, r)
	})

	return withRequestID(securityHeaders(accessLog(logger, mux))), nil
}

// sameOrigin blocks cross-site POSTs (CSRF defense in depth; there are no cookies).
func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin"
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true // non-browser clients (curl, smoke tests)
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host == r.Host
}

// ---------- rate limiting (fixed window per client IP) ----------

type window struct {
	start time.Time
	n     int
}

type limiter struct {
	mu   sync.Mutex
	max  int
	per  time.Duration
	hits map[string]*window
}

func (l *limiter) allow(key string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.hits[key]
	if !ok || now.Sub(w.start) >= l.per {
		if len(l.hits) >= maxTrackedIPs {
			for k, v := range l.hits {
				if now.Sub(v.start) >= l.per {
					delete(l.hits, k)
				}
			}
			if len(l.hits) >= maxTrackedIPs {
				return false // fail closed under memory pressure
			}
		}
		l.hits[key] = &window{start: now, n: 1}
		return true
	}
	if w.n >= l.max {
		return false
	}
	w.n++
	return true
}

// ---------- middleware & helpers ----------

type ctxKey struct{}

// logSafe strips CR/LF from request-derived values before logging. The JSON
// handler already escapes them; this keeps logs single-line even if the handler
// ever changes (CWE-117, log injection).
func logSafe(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\n", ""), "\r", "")
}

func reqID(r *http.Request) string {
	v, _ := r.Context().Value(ctxKey{}).(string)
	return v
}

func withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-Id")
		if !requestIDRe.MatchString(id) {
			b := make([]byte, 16)
			_, _ = rand.Read(b)
			id = hex.EncodeToString(b)
		}
		w.Header().Set("X-Request-Id", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, id)))
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if getenv("ENABLE_HSTS", "false") == "true" { // only behind TLS
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func accessLog(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if r.URL.Path == "/healthz" {
			return
		}
		logger.Info("request", "requestId", reqID(r), "method", r.Method, "path", logSafe(r.URL.Path),
			"status", rec.status, "durationMs", time.Since(start).Milliseconds(), "remote", clientIP(r))
	})
}

func writeError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"statusCode": status, "message": msg, "requestId": reqID(r)})
}

// clientIP uses the TCP peer address. X-Forwarded-For is ignored on purpose:
// it is client-controlled unless a trusted proxy sets it.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func getenv(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func probe(addr string) int {
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		port = "8080"
	}
	c := http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
