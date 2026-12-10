package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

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

// afterProbeVerified, when set, runs between a probe's verification and
// its slot write. Test seam only: it lets a test delete the passkey inside
// that window. Always nil in production. Tests that set it must not run
// in parallel.
var afterProbeVerified func()

type credentialRequest struct {
	SessionToken secret.String `json:"session_token"`
	CredentialID string        `json:"credential_id"` // base64url, as CredentialInfo.ID
}

type probeFinishRequest struct {
	SessionToken secret.String   `json:"session_token"`
	Credential   json.RawMessage `json:"credential"`
}

// handleProbeBegin starts the follow-up assertion that captures a freshly
// registered passkey's PRF output (see webauthn.Service.BeginKeyProbe).
// Registration itself adds no keyring slot; a successful probe does.
func (s *server) handleProbeBegin(w http.ResponseWriter, r *http.Request) {
	if !s.requireWebAuthn(w) {
		return
	}
	var req credentialRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	u, ok := s.sessionUser(w, r, req.SessionToken)
	if !ok {
		return
	}
	id, err := base64.RawURLEncoding.DecodeString(req.CredentialID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid credential_id")
		return
	}
	assertion, err := s.WebAuthn.BeginKeyProbe(r.Context(), u.Username, ceremonyKey("probe", clientFrom(r).ID, req.SessionToken), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "UNKNOWN_CREDENTIAL", "no such passkey for this user")
		return
	}
	writeJSON(w, http.StatusOK, beginResponse{PublicKeyOptions: assertion})
}

// handleProbeFinish verifies the probe and wraps the master key under the
// passkey's PRF output. The caller must treat failure as "this passkey logs
// in but can't unlock encrypted data", never as undoing the registration.
//
// As for login, the origin check runs on the same bytes Finish verifies,
// and before it, so a foreign-origin assertion doesn't consume the
// ceremony. Every failure is a 4xx.
func (s *server) handleProbeFinish(w http.ResponseWriter, r *http.Request) {
	if !s.requireWebAuthn(w) {
		return
	}
	var req probeFinishRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	u, ok := s.sessionUser(w, r, req.SessionToken)
	if !ok {
		return
	}
	client := clientFrom(r)
	if !s.originAllowed(w, client, req.Credential, webauthn.AssertionOrigin) {
		return
	}
	credentialID, prfOutput, err := s.WebAuthn.FinishKeyProbe(r.Context(), u.Username, ceremonyKey("probe", client.ID, req.SessionToken), req.Credential)
	if err != nil {
		s.Logger.Warn("webauthn: finish key probe failed", "username", u.Username, "error", err)
		writeError(w, http.StatusBadRequest, "PROBE_FAILED", "passkey probe failed")
		return
	}
	if len(prfOutput) == 0 {
		writeError(w, http.StatusUnprocessableEntity, "NO_PRF", "the authenticator did not return a PRF result")
		return
	}
	if afterProbeVerified != nil {
		afterProbeVerified()
	}
	// Under the user's lock, like delete: a passkey deleted after the
	// assertion verified gets no slot. An orphaned slot would still count
	// toward LAST_KEY_SLOT and could let the last usable slot be deleted.
	// The lock isn't reentrant: fn must not create, destroy or reap this
	// user's sessions.
	err = s.Sessions.WithUserLock(u.Username, func() error {
		return s.addSlotIfStillRegistered(r.Context(), u.Username, credentialID, prfOutput)
	})
	if err != nil {
		s.Logger.Warn("keyring: add passkey slot failed", "username", u.Username, "error", err)
		writeError(w, http.StatusConflict, "SLOT_FAILED", "could not attach this passkey to the keyring")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// errCredentialGone: the probed passkey was deleted before its slot was
// written.
var errCredentialGone = errors.New("api: passkey deleted during its probe")

// addSlotIfStillRegistered wraps the key under prfOutput only if
// credentialID is still one of username's passkeys. Callers hold the
// user's lock.
func (s *server) addSlotIfStillRegistered(ctx context.Context, username string, credentialID, prfOutput []byte) error {
	list, err := s.WebAuthn.ListCredentials(ctx, username)
	if err != nil {
		return err
	}
	want := base64.RawURLEncoding.EncodeToString(credentialID)
	if !slices.ContainsFunc(list, func(c webauthn.CredentialInfo) bool { return c.ID == want }) {
		return errCredentialGone
	}
	return s.Keyring.AddPasskeySlot(ctx, username, credentialID, prfOutput)
}

// handleCredentialsList lists the session user's passkeys, and only theirs.
func (s *server) handleCredentialsList(w http.ResponseWriter, r *http.Request) {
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
	list, err := s.WebAuthn.ListCredentials(r.Context(), u.Username)
	if err != nil {
		s.Logger.Error("webauthn: list credentials failed", "username", u.Username, "error", err)
		writeError(w, http.StatusInternalServerError, "INTERNAL", "internal error")
		return
	}
	if list == nil {
		list = []webauthn.CredentialInfo{}
	}
	writeJSON(w, http.StatusOK, struct {
		Credentials []webauthn.CredentialInfo `json:"credentials"`
	}{Credentials: list})
}

// errLastKeySlot: deleting this passkey would remove the user's last
// keyring slot.
var errLastKeySlot = errors.New("api: refusing to delete the last keyring slot")

// handleCredentialDelete removes one of the session user's passkeys and its
// keyring slot. Deleting another user's (or a missing) id is a silent
// no-op with the same 204, so ownership never leaks.
//
// The slot goes first, then the credential: if the second step fails, the
// passkey still logs in but no longer unlocks, which is recoverable. The
// reverse order could leave an orphaned slot.
func (s *server) handleCredentialDelete(w http.ResponseWriter, r *http.Request) {
	if !s.requireWebAuthn(w) {
		return
	}
	var req credentialRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	u, ok := s.sessionUser(w, r, req.SessionToken)
	if !ok {
		return
	}
	id, err := base64.RawURLEncoding.DecodeString(req.CredentialID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid credential_id")
		return
	}
	// Under the user's session lock, so the slot count can't change between
	// the check and the delete (a concurrent login). The lock isn't
	// reentrant: fn must not create, destroy or reap this user's sessions.
	err = s.Sessions.WithUserLock(u.Username, func() error {
		return s.deleteCredentialAndSlot(r.Context(), u.Username, id)
	})
	switch {
	case errors.Is(err, errLastKeySlot):
		s.Logger.Warn("keyring: refused to delete the last key slot", "username", u.Username)
		writeError(w, http.StatusConflict, "LAST_KEY_SLOT",
			"this passkey holds the user's only keyring slot; deleting it would make encrypted data unreadable")
	case err != nil:
		s.Logger.Error("webauthn: delete credential failed", "username", u.Username, "error", err)
		writeError(w, http.StatusInternalServerError, "INTERNAL", "internal error")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *server) deleteCredentialAndSlot(ctx context.Context, username string, id []byte) error {
	hasSlot, err := s.Keyring.HasPasskeySlot(ctx, username, id)
	if err != nil {
		return err
	}
	if hasSlot {
		// Never fires in normal operation: the first login is always
		// password, so the password slot always exists. Protects against
		// legacy or hand-edited data. Zero slots would make the next login
		// mint a new master key and strand everything encrypted.
		n, err := s.Keyring.CountSlots(ctx, username)
		if err != nil {
			return err
		}
		if n <= 1 {
			return errLastKeySlot
		}
		if err := s.Keyring.RemoveSlotForCredential(ctx, username, id); err != nil {
			return err
		}
	}
	return s.WebAuthn.DeleteCredential(ctx, username, id)
}
