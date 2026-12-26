package sqlite

import (
	"context"
	"database/sql"
	"time"
)

const MaxBanSeconds = 365 * 24 * 60 * 60

type BanSettings struct {
	DefaultSeconds *int `json:"default_sec"`
	Escalate       bool `json:"escalate"`
	Multiplier     int  `json:"multiplier"`
}

func (db *DB) BanSettings(ctx context.Context) (BanSettings, error) {
	var b BanSettings
	err := db.QueryRow(ctx, `SELECT manual_ban_sec,login_escalation,login_multiplier FROM ui_settings WHERE id=1`).Scan(&b.DefaultSeconds, &b.Escalate, &b.Multiplier)
	return b, err
}

func (db *DB) SetBanSettings(ctx context.Context, b BanSettings) error {
	if b.Multiplier < 2 || b.Multiplier > 10 || (b.DefaultSeconds != nil && (*b.DefaultSeconds < 60 || *b.DefaultSeconds > MaxBanSeconds)) {
		return ErrPortRange
	}
	return db.Do(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE ui_settings SET manual_ban_sec=?,login_escalation=?,login_multiplier=? WHERE id=1`, b.DefaultSeconds, b.Escalate, b.Multiplier)
		return err
	})
}

type BanEvent struct {
	ID      int64   `json:"id"`
	Event   string  `json:"event"`
	Scope   string  `json:"scope"`
	Key     string  `json:"key"`
	CIDR    string  `json:"cidr"`
	Source  string  `json:"source"`
	Reason  string  `json:"reason"`
	Created string  `json:"created_at"`
	Expires *string `json:"expires_at"`
	At      string  `json:"event_at"`
}

// archiveBans runs in the deleting transaction. The predicate is a fixed
// internal SQL fragment with all external values passed as parameters.
func archiveBans(ctx context.Context, tx *sql.Tx, event, stamp, predicate string, args ...any) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO ban_history(event,scope,scope_key,cidr,source,reason,created_at,expires_at,event_at)
 SELECT CASE WHEN expires_at IS NOT NULL AND expires_at<=? THEN 'expired' ELSE ? END,
 scope,scope_key,cidr,source,reason,created_at,expires_at,? FROM access_rules WHERE action='ban' AND (`+predicate+`)`, append([]any{stamp, event, stamp}, args...)...)
	return err
}

func (db *DB) RecordLoginBlock(ctx context.Context, ip string, start, end time.Time) error {
	return db.Do(ctx, func(tx *sql.Tx) error {
		at := start.UTC().Format(time.RFC3339Nano)
		_, err := tx.ExecContext(ctx, `INSERT INTO ban_history(event,scope,scope_key,cidr,source,reason,created_at,expires_at,event_at)
  VALUES ('limited','login','',?,'guard','password_failures',?,?,?)`, ip, at, end.UTC().Format(time.RFC3339Nano), at)
		return err
	})
}

func (db *DB) BanHistory(ctx context.Context, before int64, search string) ([]BanEvent, error) {
	rows, err := db.QueryRows(ctx, `SELECT id,event,scope,scope_key,cidr,source,reason,created_at,expires_at,event_at FROM ban_history
 WHERE (?=0 OR id<?) AND (?='' OR instr(cidr,?)>0 OR instr(scope_key,?)>0 OR instr(reason,?)>0)
 ORDER BY id DESC LIMIT 51`, before, before, search, search, search, search)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []BanEvent{}
	for rows.Next() {
		var e BanEvent
		if err := rows.Scan(&e.ID, &e.Event, &e.Scope, &e.Key, &e.CIDR, &e.Source, &e.Reason, &e.Created, &e.Expires, &e.At); err != nil {
			return nil, err
		}
		items = append(items, e)
	}
	return items, rows.Err()
}
