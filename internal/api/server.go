// Package api is miranda-auth's HTTP JSON API (extraction plan §4.2).
// Every /v1/* call is authenticated by a per-client static bearer token;
// clients are trusted backends (Miranda, the baby terminal) that relay raw
// browser payloads — this package verifies every password and passkey
// proof itself and never accepts a backend's claim that a user logged in.
//
// Request bodies are never logged; password and session_token fields are
// decoded straight into secret.String so they can't leak into a log line.
package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/archer-developer/miranda-auth/internal/keyring"
	"github.com/archer-developer/miranda-auth/internal/ratelimit"
	"github.com/archer-developer/miranda-auth/internal/sessions"
	"github.com/archer-developer/miranda-auth/internal/users"
	"github.com/archer-developer/miranda-auth/internal/webauthn"
)

// maxBodyBytes bounds every request body. A WebAuthn response is a few KB.
const maxBodyBytes = 64 << 10

// Client is one configured backend with its resolved bearer token.
type Client struct {
	ID             string
	Token          string
	AllowedOrigins []string
	KeyRelease     bool
}

// Deps are the API's collaborators, wired in cmd/miranda-auth.
type Deps struct {
	Clients  []Client
	Users    *users.Registry
	Sessions *sessions.Store
	Keyring  *keyring.Service
	WebAuthn *webauthn.Service // nil when webauthn.enabled is false
	Limiter  *ratelimit.Limiter
	Logger   *slog.Logger
	// RetainKeysAfterExpiry is keys.lock_on_expiry false: GET /v1/keys
	// releases any unlocked key without requiring a live key-bearing
	// session. The zero value is the strict rule.
	RetainKeysAfterExpiry bool
}

type server struct {
	Deps
	// tokenDigests[i] is the SHA-256 of Clients[i].Token. Comparing digests
	// keeps the compare length-independent, so timing doesn't leak a
	// token's length.
	tokenDigests [][sha256.Size]byte
}

// New builds the top-level handler: unauthenticated GET /healthz and the
// client-authenticated /v1/* API.
func New(d Deps) http.Handler {
	s := &server{Deps: d, tokenDigests: make([][sha256.Size]byte, len(d.Clients))}
	for i, c := range d.Clients {
		s.tokenDigests[i] = sha256.Sum256([]byte(c.Token))
	}

	v1 := http.NewServeMux()
	v1.HandleFunc("GET /v1/info", s.handleInfo)
	v1.HandleFunc("GET /v1/users", s.handleUsers)
	// Routes added by later tasks go here, below this line.
	v1.HandleFunc("POST /v1/login/password", s.handlePasswordLogin)
	v1.Handle("GET /v1/keys/{username}", s.requireKeyRelease(s.handleKey))
	v1.HandleFunc("POST /v1/sessions/introspect", s.handleIntrospect)
	v1.HandleFunc("POST /v1/logout", s.handleLogout)
	v1.HandleFunc("POST /v1/webauthn/login/begin", s.handleWebAuthnLoginBegin)
	v1.HandleFunc("POST /v1/webauthn/login/finish", s.handleWebAuthnLoginFinish)
	v1.Handle("POST /v1/webauthn/register/begin", s.requireKeyRelease(s.handleRegisterBegin))
	v1.Handle("POST /v1/webauthn/register/finish", s.requireKeyRelease(s.handleRegisterFinish))
	v1.Handle("POST /v1/webauthn/register/probe-begin", s.requireKeyRelease(s.handleProbeBegin))
	v1.Handle("POST /v1/webauthn/register/probe-finish", s.requireKeyRelease(s.handleProbeFinish))
	v1.Handle("POST /v1/webauthn/credentials/list", s.requireKeyRelease(s.handleCredentialsList))
	v1.Handle("POST /v1/webauthn/credentials/delete", s.requireKeyRelease(s.handleCredentialDelete))

	// Unknown /v1/ routes get the JSON error shape, not ServeMux's text 404.
	v1.HandleFunc("/v1/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "no such endpoint")
	})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.Handle("/v1/", s.authenticateClient(s.logRequests(v1)))
	return mux
}

type clientKey struct{}

func clientFrom(r *http.Request) Client {
	c, _ := r.Context().Value(clientKey{}).(Client)
	return c
}

// authenticateClient resolves the calling client from its bearer token.
func (s *server) authenticateClient(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		presented, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || presented == "" {
			s.Logger.Warn("client auth failed", "reason", "missing token", "path", r.URL.Path, "remote", r.RemoteAddr)
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED_CLIENT", "missing or malformed Authorization header")
			return
		}

		presentedDigest := sha256.Sum256([]byte(presented))
		var matched *Client
		for i := range s.Clients {
			// Compare against every client without stopping early, so timing
			// doesn't reveal which client's token was matched.
			if subtle.ConstantTimeCompare(presentedDigest[:], s.tokenDigests[i][:]) == 1 {
				matched = &s.Clients[i]
			}
		}
		if matched == nil {
			s.Logger.Warn("client auth failed", "reason", "unknown token", "path", r.URL.Path, "remote", r.RemoteAddr)
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED_CLIENT", "invalid client token")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientKey{}, *matched)))
	})
}

// requireKeyRelease limits an endpoint to clients with key_release.
func (s *server) requireKeyRelease(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !clientFrom(r).KeyRelease {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "this client may not use this endpoint")
			return
		}
		next(w, r)
	})
}

type logFieldsKey struct{}

// logFields lets a handler name the user a request concerns, so the one
// request log line carries it without handlers logging bodies. code is the
// error code writeError sent, if any.
type logFields struct {
	username string
	code     string
}

// noteUser records the user's name for the request log line. It takes a
// users.User, not a string, so only an identity the server has resolved
// (a successful login, a live session, a configured user) can reach the
// log, never the raw username field of a request: people type passwords
// into username boxes, and a failed login must not write that into the log.
func noteUser(r *http.Request, u users.User) {
	if f, ok := r.Context().Value(logFieldsKey{}).(*logFields); ok {
		f.username = u.Username
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	fields *logFields
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

// logRequests writes one line per authenticated request: client, method,
// path, username (if a handler noted one), status, error code (if
// writeError sent one) and duration. Never the
// body, never headers.
func (s *server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		fields := &logFields{}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK, fields: fields}
		next.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), logFieldsKey{}, fields)))
		s.Logger.Info("request",
			"client", clientFrom(r).ID,
			"method", r.Method,
			"path", r.URL.Path,
			"username", fields.username,
			"status", rec.status,
			"code", fields.code,
			"duration_ms", time.Since(start).Milliseconds())
	})
}

type errorBody struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeError writes the JSON error shape and, inside logRequests, records
// code for the request log line.
func writeError(w http.ResponseWriter, status int, code, message string) {
	if rec, ok := w.(*statusRecorder); ok {
		rec.fields.code = code
	}
	writeJSON(w, status, errorBody{Error: errorDetail{Code: code, Message: message}})
}

// decodeJSON decodes a bounded, strict JSON body into dst, writing a 400 and
// returning false on any problem.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON body")
		return false
	}
	// Exactly one JSON value: trailing values or garbage are rejected.
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON body")
		return false
	}
	return true
}

type userView struct {
	Username string `json:"username"`
	FullName string `json:"full_name,omitempty"`
}

func viewOf(u users.User) userView {
	return userView{Username: u.Username, FullName: u.FullName}
}

func (s *server) handleInfo(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, struct {
		WebAuthnEnabled bool `json:"webauthn_enabled"`
	}{WebAuthnEnabled: s.WebAuthn != nil})
}

func (s *server) handleUsers(w http.ResponseWriter, _ *http.Request) {
	all := s.Users.All()
	views := make([]userView, 0, len(all))
	for _, u := range all {
		views = append(views, viewOf(u))
	}
	writeJSON(w, http.StatusOK, struct {
		Users []userView `json:"users"`
	}{Users: views})
}

// sessionResponse is returned by every successful login. KeyBearing says
// whether this session holds the user's key unlocked (always false for a
// verify-only client).
type sessionResponse struct {
	SessionToken string    `json:"session_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	KeyBearing   bool      `json:"key_bearing"`
	User         userView  `json:"user"`
}
