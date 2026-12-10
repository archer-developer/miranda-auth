package api

import (
	"encoding/json"
	"net/http"

	"github.com/archer-developer/miranda-auth/internal/secret"
	"github.com/archer-developer/miranda-auth/internal/webauthn"
)

// Passkey management (key_release clients only — passkeys are managed from
// Miranda's Profile screen). Ceremony state is keyed by ceremonyKey: the
// purpose, the client and a hash of the session token.

type registerFinishRequest struct {
	SessionToken secret.String   `json:"session_token"`
	Credential   json.RawMessage `json:"credential"`
	Nickname     string          `json:"nickname"`
}

func (s *server) handleRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if !s.requireWebAuthn(w) {
		return
	}
	var req tokenRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	u, ok := s.sessionUser(w, r, req.SessionToken)
	if !ok {
		return
	}
	creation, err := s.WebAuthn.BeginRegistration(r.Context(), u.Username, ceremonyKey("reg", clientFrom(r).ID, req.SessionToken))
	if err != nil {
		s.Logger.Error("webauthn: begin registration failed", "username", u.Username, "error", err)
		writeError(w, http.StatusInternalServerError, "INTERNAL", "internal error")
		return
	}
	writeJSON(w, http.StatusOK, beginResponse{PublicKeyOptions: creation})
}

func (s *server) handleRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if !s.requireWebAuthn(w) {
		return
	}
	var req registerFinishRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	u, ok := s.sessionUser(w, r, req.SessionToken)
	if !ok {
		return
	}
	if !s.originAllowed(w, clientFrom(r), req.Credential, webauthn.AttestationOrigin) {
		return
	}
	info, err := s.WebAuthn.FinishRegistration(r.Context(), u.Username, ceremonyKey("reg", clientFrom(r).ID, req.SessionToken), req.Nickname, req.Credential)
	if err != nil {
		s.Logger.Warn("webauthn: finish registration failed", "username", u.Username, "error", err)
		writeError(w, http.StatusBadRequest, "REGISTRATION_FAILED", "passkey registration failed")
		return
	}
	writeJSON(w, http.StatusOK, info)
}
