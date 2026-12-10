package keyring

import (
	"context"
)

// HasPasskeySlot reports whether username's key is wrapped under
// credentialID's PRF output.
func (svc *Service) HasPasskeySlot(ctx context.Context, username string, credentialID []byte) (bool, error) {
	_, ok, err := svc.store.GetSlot(ctx, username, SlotTypeWebAuthn, slotRefForCredential(credentialID))
	return ok, err
}

// CountSlots returns how many slots of any type username has. Passkey
// deletion refuses to remove the last one: zero slots means the next
// unlock mints a new master key.
func (svc *Service) CountSlots(ctx context.Context, username string) (int, error) {
	return svc.store.CountSlots(ctx, username)
}
