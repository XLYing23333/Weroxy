package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"weroxy/server/internal/metrics"
)

func TestVisitorCheckpointReplayRestartAndEviction(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "test.db")
	db, e := Open(path, DefaultQueue)
	if e != nil {
		t.Fatal(e)
	}
	c := metrics.New()
	for i := 0; i < 1100; i++ {
		id := string(rune(i + 100))
		c.Open(metrics.Weroxy, id, 1, 1)
		c.Annotate(metrics.Weroxy, id, "box", "192.0.2.1", "")
		c.Add(metrics.Weroxy, id, metrics.Up, 2)
		c.Close(metrics.Weroxy, id)
	}
	local := c.VisitorTotals(metrics.Weroxy, 1)
	if len(local) != 1 || local[0].Connections != 1100 {
		t.Fatal("eviction lost totals")
	}
	for i := 0; i < 2; i++ {
		if e = db.SaveVisitorTotals(ctx, local); e != nil {
			t.Fatal(e)
		}
	}
	rows, _, e := db.VisitorPage(ctx, metrics.Weroxy, 1, "", 100, c.VisitorRunID(), local)
	c.FillVisitorActivity(metrics.Weroxy, 1, rows)
	if e != nil || len(rows) != 1 || rows[0].Connections != 1100 || rows[0].Bytes != 2200 {
		t.Fatalf("replay: %+v %v", rows, e)
	}
	db.Close()
	db, e = Open(path, DefaultQueue)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	n := metrics.New()
	n.Open(metrics.Weroxy, "new", 1, 1)
	n.Annotate(metrics.Weroxy, "new", "renamed", "192.0.2.1", "")
	rows, _, e = db.VisitorPage(ctx, metrics.Weroxy, 1, "", 100, n.VisitorRunID(), n.VisitorTotals(metrics.Weroxy, 1))
	n.FillVisitorActivity(metrics.Weroxy, 1, rows)
	if e != nil || len(rows) != 1 || rows[0].Connections != 1101 || rows[0].ActiveConnections != 1 {
		t.Fatalf("restart overlay: %+v %v", rows, e)
	}
	if e = db.HideVisitors(ctx, metrics.Weroxy, 1, []string{"192.0.2.1"}); e != nil {
		t.Fatal(e)
	}
	rows, _, e = db.VisitorPage(ctx, metrics.Weroxy, 1, "", 100, "", nil)
	if e != nil || len(rows) != 0 {
		t.Fatal("hidden visitor restored")
	}
	if e = db.SaveVisitorTotals(ctx, n.VisitorTotals(metrics.Weroxy, 1)); e != nil {
		t.Fatal(e)
	}
	rows, _, e = db.VisitorPage(ctx, metrics.Weroxy, 1, "", 100, "", nil)
	if e != nil || len(rows) != 1 || rows[0].Connections != 1101 {
		t.Fatal("new visit failed to reappear")
	}
}

func TestVisitorPaginationAndStaleHideCheckpoint(t *testing.T) {
	db, e := Open(filepath.Join(t.TempDir(), "page.db"), DefaultQueue)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	c := metrics.New()
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		c.Open(metrics.Weroxy, ip, 1, 1)
		c.Annotate(metrics.Weroxy, ip, "box", ip, "")
		c.Close(metrics.Weroxy, ip)
	}
	stale := c.VisitorTotals(metrics.Weroxy, 1)
	if e = db.SaveVisitorTotals(t.Context(), stale); e != nil {
		t.Fatal(e)
	}
	c.DeleteVisitors(metrics.Weroxy, 1, []string{"192.0.2.1"})
	if e = db.SaveVisitorTotals(t.Context(), c.VisitorTotals(metrics.Weroxy, 1)); e != nil {
		t.Fatal(e)
	}
	if e = db.SaveVisitorTotals(t.Context(), stale); e != nil {
		t.Fatal(e)
	}
	first, next, e := db.VisitorPage(t.Context(), metrics.Weroxy, 1, "", 1, "", nil)
	if e != nil || len(first) != 0 || next != "192.0.2.1" {
		t.Fatalf("hidden page: %+v %q %v", first, next, e)
	}
	second, next, e := db.VisitorPage(t.Context(), metrics.Weroxy, 1, next, 1, "", nil)
	if e != nil || len(second) != 1 || second[0].IP != "192.0.2.2" || next != "192.0.2.2" {
		t.Fatal("cursor skipped visitor")
	}
	rows, _, e := db.VisitorPage(t.Context(), metrics.Legacy, 1, "", 100, "", nil)
	if e != nil || len(rows) != 0 {
		t.Fatal("protocol leak")
	}
	rows, _, e = db.VisitorPage(t.Context(), metrics.Weroxy, 2, "", 100, "", nil)
	if e != nil || len(rows) != 0 {
		t.Fatal("new identity inherited counters")
	}
}

func TestVisitorNewBaselineAndObsoleteRunCleanup(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "visitors.db"), DefaultQueue)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	first := metrics.VisitorTotal{RunID: "current", Protocol: "weroxy", DeviceID: 1, IP: "192.0.2.1", Connections: 5, Bytes: 20, FirstVersion: 1, Version: 5}
	next := first
	next.Connections, next.Bytes, next.FirstVersion, next.Version = 1, 2, 8, 8
	old := first
	old.RunID = "previous"
	for _, v := range []metrics.VisitorTotal{old, first} {
		if err := db.SaveVisitorTotals(ctx, []metrics.VisitorTotal{v}); err != nil {
			t.Fatal(err)
		}
	}
	check := func() {
		t.Helper()
		rows, _, err := db.VisitorPage(ctx, "weroxy", 1, "", 30, "current", []metrics.VisitorTotal{next})
		if err != nil || len(rows) != 1 || rows[0].Connections != 11 || rows[0].Bytes != 42 {
			t.Fatal(rows, err)
		}
	}
	check()
	for _, v := range []metrics.VisitorTotal{next, first, next} {
		if err := db.SaveVisitorTotals(ctx, []metrics.VisitorTotal{v}); err != nil {
			t.Fatal(err)
		}
	}
	if more, err := db.PruneVisitorCheckpoints(ctx, "current"); err != nil || more {
		t.Fatal(more, err)
	}
	check()
	var remaining int
	if err := db.QueryRow(ctx, "SELECT count(*) FROM visitor_checkpoints").Scan(&remaining); err != nil || remaining != 1 {
		t.Fatal(remaining, err)
	}
}

func TestVisitorRetentionBoundsBothTables(t *testing.T) {
	db := openTemp(t, DefaultQueue)
	ctx := t.Context()
	if err := db.Do(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE metric_row_budgets SET max_rows=2 WHERE table_name='visitor_totals'")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for i, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.2", "192.0.2.3"} {
		v := metrics.VisitorTotal{RunID: "run", Protocol: "weroxy", DeviceID: 1, IP: ip, Last: int64(i), Connections: 1, Version: uint64(i + 1)}
		if err := db.SaveVisitorTotals(ctx, []metrics.VisitorTotal{v}); err != nil {
			t.Fatal(err)
		}
	}
	for _, table := range []string{"visitor_totals", "visitor_checkpoints"} {
		var n, old int
		if err := db.QueryRow(ctx, "SELECT count(*),sum(source_ip='192.0.2.1') FROM "+table).Scan(&n, &old); err != nil || n != 2 || old != 0 {
			t.Fatal(table, n, old, err)
		}
	}
}
