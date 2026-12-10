package api

import (
	"net/http"
	"time"

	"github.com/archer-developer/miranda-auth/internal/secret"
)

type tokenRequest struct {
	SessionToken secret.String `json:"session_token"`
}

// introspectResponse: an inactive session is exactly {"active":false}.
// For an active one key_bearing is omitted when false.
type introspectResponse struct {
	Active     bool      `json:"active"`
	User       *userView `json:"user,omitempty"`
	ExpiresAt  time.Time `json:"expires_at,omitzero"`
	KeyBearing bool      `json:"key_bearing,omitzero"`
}

// handleIntrospect reports whether a session is live for the calling
// client. Unknown, expired, logged-out and other-client sessions all read
// as {"active":false} with no further detail.
func (s *server) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	sess, ok := s.Sessions.Get(req.SessionToken.Value(), clientFrom(r).ID)
	if !ok {
		writeJSON(w, http.StatusOK, introspectResponse{})
		return
	}
	u, ok := s.Users.Get(sess.Username)
	if !ok { // user removed from config since login
		writeJSON(w, http.StatusOK, introspectResponse{})
		return
	}
	noteUser(r, u) // resolved from the live session, never from the request
	view := viewOf(u)
	writeJSON(w, http.StatusOK, introspectResponse{Active: true, User: &view, ExpiresAt: sess.ExpiresAt, KeyBearing: sess.KeyBearing})
}

// handleLogout ends a session (idempotent, also for an expired one) and
// locks the user's key when that was their last live key-bearing session
// (extraction plan §4.3). The lock runs inside Destroy, under the user's
// session lock, so a concurrent login can't slip in between.
func (s *server) handleLogout(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	username, found := s.Sessions.Destroy(req.SessionToken.Value(), clientFrom(r).ID, func(username string) {
		s.Keyring.Lock(username)
		s.Logger.Info("keyring: locked after the last key-bearing session ended", "username", username, "reason", "logout")
	})
	if found {
		// username comes from the destroyed session, not the request.
		if u, ok := s.Users.Get(username); ok {
			noteUser(r, u)
		}
	}
	writeJSON(w, http.StatusOK, struct{}{})
}
