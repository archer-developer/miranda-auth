// Package consistency backs miranda-auth's startup check that the moved
// webauthn.db and keyring.db only reference configured users (extraction
// plan §4.1). Wrapped master keys are AAD-bound to the username, so a
// stored username missing from config means a stranded key — refusing to
// start beats discovering it later as a silent login failure.
package consistency

import (
	"maps"
	"slices"
)

// UnknownUsernames returns the sorted, de-duplicated names across stored
// for which known returns false.
func UnknownUsernames(known func(string) bool, stored ...[]string) []string {
	unknown := make(map[string]bool)
	for _, list := range stored {
		for _, name := range list {
			if !known(name) {
				unknown[name] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(unknown))
}
