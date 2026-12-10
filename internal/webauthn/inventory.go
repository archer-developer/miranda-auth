package webauthn

import (
	"context"
	"fmt"
)

// CredentialUsernames returns every distinct username owning at least one
// credential under any rpid, sorted. A credential whose owner is missing
// from config is a stranded passkey: miranda-auth's startup consistency
// check treats it as fatal (see keyring.Store.Usernames).
func (s *Store) CredentialUsernames(ctx context.Context) ([]string, error) {
	return s.listUsernames(ctx, `SELECT DISTINCT username FROM webauthn_credentials ORDER BY username`)
}

// HandleUsernames returns every distinct username with a user handle row,
// sorted. A handle alone (a registration that was started but never
// finished, or a removed user's leftovers) holds no key material, so the
// consistency check only warns about unknown names here.
func (s *Store) HandleUsernames(ctx context.Context) ([]string, error) {
	return s.listUsernames(ctx, `SELECT DISTINCT username FROM webauthn_users ORDER BY username`)
}

func (s *Store) listUsernames(ctx context.Context, query string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("webauthn: list usernames: %w", err)
	}
	defer rows.Close()

	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("webauthn: scan username: %w", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("webauthn: list usernames: %w", err)
	}
	return names, nil
}

// CountForeignRPIDCredentials returns how many stored credentials belong to
// an rpid other than rpid — passkeys a changed webauthn.rp_id has
// orphaned. Startup logs a warning when this is non-zero.
func (s *Store) CountForeignRPIDCredentials(ctx context.Context, rpid string) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM webauthn_credentials WHERE rpid <> ?`, rpid).Scan(&n); err != nil {
		return 0, fmt.Errorf("webauthn: count foreign-rpid credentials: %w", err)
	}
	return n, nil
}
