package sqlite

import (
	"database/sql"
	"testing"
)

func TestBanHistoryBoundedAndAtomic(t *testing.T) {
	db := openTemp(t, DefaultQueue)
	ctx := t.Context()
	if err := db.Do(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<4100)
  INSERT INTO ban_history(event,scope,scope_key,cidr,source,reason,created_at,event_at)
  SELECT 'added','global','','192.0.2.1/32','web','','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z' FROM n`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var total, minID int
	if err := db.QueryRow(ctx, "SELECT count(*),min(id) FROM ban_history").Scan(&total, &minID); err != nil || total != 4096 || minID != 5 {
		t.Fatal(err, total, minID)
	}
	rule := AccessRule{Scope: "global", Action: "ban", CIDR: "192.0.2.3/32"}
	if err := db.AddAccessRule(ctx, rule); err != nil {
		t.Fatal(err)
	}
	if err := db.Do(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TEMP TRIGGER history_failed BEFORE INSERT ON ban_history BEGIN SELECT RAISE(ABORT,'unavailable'); END`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if db.DeleteAccessRule(ctx, rule) == nil {
		t.Fatal("history failure ignored")
	}
	rows, err := db.ListAccessRules(ctx)
	if err != nil || len(rows) != 1 || rows[0].ExpiresAt != nil {
		t.Fatal(rows, err)
	}
}

func TestExistingBanExpirySurvivesMigration(t *testing.T) {
	scripts, err := migrationScripts()
	if err != nil {
		t.Fatal(err)
	}
	old, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	old.SetMaxOpenConns(1)
	for _, s := range scripts {
		if s.version == 45 {
			if _, err = old.Exec(`INSERT INTO access_rules(scope,scope_key,action,cidr,created_at,expires_at)
   VALUES ('device','box','ban','192.0.2.1/32','2026-01-01T00:00:00Z','2026-01-01T00:30:00Z'),
   ('forward','box|127.0.0.1:29001','ban','192.0.2.2/32','2026-01-01T00:00:00Z',NULL),
   ('global','','ban','192.0.2.3/32','2026-01-01T00:00:00Z','2099-01-01T00:00:00Z')`); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := old.Exec(s.body); err != nil {
			t.Fatal(err)
		}
	}
	db := &DB{sql: old}
	rules, err := db.ListAccessRules(t.Context())
	if err != nil || len(rules) != 2 || rules[0].Key != "box|127.0.0.1:29001" || rules[0].ExpiresAt != nil || rules[1].ExpiresAt == nil || rules[1].ExpiresAt.Year() != 2099 {
		t.Fatal(rules, err)
	}
	settings, err := db.BanSettings(t.Context())
	if err != nil || settings.DefaultSeconds != nil || settings.Escalate {
		t.Fatal(settings, err)
	}
}
