package api

import (
	"encoding/hex"
	"net/http"
)

type keyResponse struct {
	KeyHex string `json:"key_hex"`
}

// handleKey releases a user's unlocked master key (lowercase hex, 64 chars)
// to a key_release client. 409 KEY_LOCKED unless the key is in the cache
// and, by default, the user has a live key-bearing session. Checking the
// session too means an expired session can't release the key in the
// window before the reaper locks it. With RetainKeysAfterExpiry
// (keys.lock_on_expiry false) expiry never locks the key, so that check is
// skipped: Miranda's session-less channels (voice, Telegram, ...) read the
// key while it stays unlocked. The key never appears in a log line
// (logRequests logs no bodies).
func (s *server) handleKey(w http.ResponseWriter, r *http.Request) {
	u, ok := s.Users.Get(r.PathValue("username"))
	if !ok {
		writeError(w, http.StatusConflict, "KEY_LOCKED", "the user's key is not unlocked")
		return
	}
	noteUser(r, u) // a configured user, never an arbitrary path segment

	if !s.RetainKeysAfterExpiry && !s.Sessions.HasKeyBearing(u.Username) {
		writeError(w, http.StatusConflict, "KEY_LOCKED", "the user's key is not unlocked")
		return
	}
	key, ok := s.Keyring.Get(u.Username)
	if !ok {
		writeError(w, http.StatusConflict, "KEY_LOCKED", "the user's key is not unlocked")
		return
	}
	writeJSON(w, http.StatusOK, keyResponse{KeyHex: hex.EncodeToString(key)})
	clear(key) // Get returns an independent copy; drop it once encoded
}
