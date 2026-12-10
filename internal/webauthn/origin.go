package webauthn

import (
	"fmt"

	"github.com/go-webauthn/webauthn/protocol"
)

// AssertionOrigin returns the origin the browser recorded in a login or key
// probe response's clientDataJSON. go-webauthn already checks it against
// the relying party's rp_origins; miranda-auth additionally restricts each
// client to its own allowed_origins (extraction plan §4.2), so a backend
// can only complete ceremonies that ran on its own site.
func AssertionOrigin(body []byte) (string, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return "", fmt.Errorf("webauthn: parse assertion: %w", err)
	}
	return parsed.Response.CollectedClientData.Origin, nil
}

// AttestationOrigin is AssertionOrigin for a registration response.
func AttestationOrigin(body []byte) (string, error) {
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return "", fmt.Errorf("webauthn: parse attestation: %w", err)
	}
	return parsed.Response.CollectedClientData.Origin, nil
}
