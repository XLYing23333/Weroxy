package metrics

import "testing"

func TestDeleteOfflineVisitorsPreservesDetailsAndTotals(t *testing.T) {
	c := New()
	c.Open(Weroxy, "one", 1, 1)
	c.Annotate(Weroxy, "one", "device", "127.0.0.1", "")
	c.Add(Weroxy, "one", Up, 100)
	deleted, busy, _ := c.DeleteVisitors(Weroxy, 1, []string{"127.0.0.1"})
	if len(deleted) != 0 || len(busy) != 1 {
		t.Fatal("deleted active visitor")
	}
	c.Close(Weroxy, "one")
	deleted, busy, _ = c.DeleteVisitors(Weroxy, 1, []string{"127.0.0.1"})
	if len(deleted) != 1 || len(busy) != 0 || len(c.DeviceVisitors(Weroxy, 1)) != 0 {
		t.Fatal("offline visitor retained")
	}
	snap := c.Snapshot()
	if snap.GlobalUp != 100 || len(snap.Sessions) != 1 {
		t.Fatal("deleted accounting or details")
	}
	c.Open(Legacy, "same", 1, 1)
	c.Annotate(Legacy, "same", "device", "127.0.0.1", "")
	if len(c.DeviceVisitors(Legacy, 1)) != 1 {
		t.Fatal("protocols mixed")
	}
	c.Open(Weroxy, "new", 1, 1)
	c.Annotate(Weroxy, "new", "device", "127.0.0.1", "")
	if r := c.DeviceVisitors(Weroxy, 1); len(r) != 1 || !r[0].Active || r[0].Connections != 1 {
		t.Fatal("new visit did not reappear")
	}
}

func TestBatchVisitorDeleteKeepsActivePeerAndAccounting(t *testing.T) {
	c := New()
	c.Open(Weroxy, "active", 1, 2)
	c.Annotate(Weroxy, "active", "box", "192.0.2.1", "")
	c.Open(Weroxy, "closed", 1, 2)
	c.Annotate(Weroxy, "closed", "box", "192.0.2.2", "")
	c.Add(Weroxy, "closed", Up, 42)
	c.Close(Weroxy, "closed")
	deleted, busy, _ := c.DeleteVisitors(Weroxy, 1, []string{"192.0.2.1", "192.0.2.2"})
	if len(deleted) != 1 || deleted[0] != "192.0.2.2" || len(busy) != 1 || busy[0] != "192.0.2.1" {
		t.Fatalf("partial result: %v %v", deleted, busy)
	}
	visitors := c.DeviceVisitors(Weroxy, 1)
	if len(visitors) != 1 || visitors[0].IP != "192.0.2.1" || !visitors[0].Active {
		t.Fatalf("active peer disappeared: %+v", visitors)
	}
	if c.Snapshot().GlobalUp != 42 || c.Snapshot().ForwardUp[2] != 42 {
		t.Fatal("deletion changed traffic accounting")
	}
}

func TestVisitorCapacityEvictsOnlyDurableEntries(t *testing.T) {
	c := New()
	for n := 0; n < maxVisitorTotals; n++ {
		k := visitorKey{Weroxy, int64(n + 1), "192.0.2.1"}
		c.markVisitorLocked(k, c.visitorLocked(k))
	}
	batch := c.DrainVisitorTotals(1)
	want := visitorKey{Legacy, 1, "192.0.2.2"}
	if c.visitorLocked(want) != nil {
		t.Fatal("evicted a pending write")
	}
	c.AckVisitorTotals(batch)
	v := c.visitorLocked(want)
	if v == nil || v.FirstVersion <= batch[0].Version || len(c.visitors) != maxVisitorTotals {
		t.Fatal("durable slot not reused")
	}
}

func TestPagedVisitorActivityTracksCloseAndReannotation(t *testing.T) {
	c := New()
	for _, id := range []string{"1", "2"} {
		c.Open(Weroxy, id, 1, 1)
		c.Annotate(Weroxy, id, "device", "192.0.2.1", "")
	}
	c.Annotate(Weroxy, "1", "device", "192.0.2.2", "")
	c.Close(Weroxy, "2")
	c.Close(Weroxy, "2")
	page := []Visitor{{IP: "192.0.2.1"}, {IP: "192.0.2.2"}}
	c.FillVisitorActivity(Weroxy, 1, page)
	if page[0].Active || !page[1].Active || page[1].ActiveConnections != 1 {
		t.Fatal(page)
	}
	c.Close(Weroxy, "1")
	if len(c.activeVisitors) != 0 {
		t.Fatal("retained inactive identities")
	}
}
