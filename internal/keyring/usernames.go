package keyring

import (
	"context"
	"fmt"
)

// Usernames returns every distinct username that owns at least one slot,
// sorted. Used by miranda-auth's startup consistency check
// (cmd/miranda-auth checkStores): wrapped keys are AAD-bound to the
// username, so a slot whose owner is missing from config is a stranded key.
func (s *Store) Usernames(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT username FROM keyring_slots ORDER BY username`)
	if err != nil {
		return nil, fmt.Errorf("keyring: list usernames: %w", err)
	}
	defer rows.Close()

	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("keyring: scan username: %w", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("keyring: list usernames: %w", err)
	}
	return names, nil
}
