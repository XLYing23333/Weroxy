package sqlite

import (
	"context"
	"database/sql"
	"strings"

	"weroxy/server/internal/policy"
)

func readForwardSources(raw string) (policy.SourceList, error) {
	if raw == "" {
		return nil, nil
	}
	return policy.ParseSources(strings.Split(raw, "\n"))
}

// SetForwardSources runs in the listener mutation transaction.
func (db *DB) SetForwardSources(ctx context.Context, protocol, device, listen string, sources policy.SourceList) error {
	var query string
	switch protocol {
	case "legacy":
		query = `UPDATE legacy_forwards SET source_addresses=? WHERE listen=? AND device_id=(SELECT id FROM legacy_devices WHERE name=?)`
	case "weroxy":
		query = `UPDATE weroxy_forwards SET source_addresses=? WHERE listen=? AND device_id=(SELECT id FROM weroxy_devices WHERE name=?)`
	default:
		return ErrPortRange
	}
	return db.Do(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, query, strings.Join(sources.Entries(), "\n"), listen, device)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err == nil && count != 1 {
			return sql.ErrNoRows
		}
		return err
	})
}
