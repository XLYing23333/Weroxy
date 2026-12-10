package metrics

import (
	"net"
	"time"
)

type visitorKey struct {
	Protocol string
	DeviceID int64
	IP       string
}

// VisitorTotal is an absolute per-process checkpoint, independent of detail retention.
type VisitorTotal struct {
	RunID       string
	Protocol    string
	DeviceID    int64
	IP          string
	OS          string
	Connections uint64
	Bytes       uint64
	Version     uint64
	// FirstVersion starts a new counter baseline after a durable entry is evicted.
	FirstVersion uint64
	Last         int64
	Since        string
	Hidden       bool
}

const maxVisitorTotals = 8192

func (c *Counters) visitorLocked(k visitorKey) *VisitorTotal {
	if v := c.visitors[k]; v != nil {
		return v
	}
	if len(c.visitors) >= maxVisitorTotals {
		for clean := range c.visitorClean {
			delete(c.visitorClean, clean)
			delete(c.visitors, clean)
			break
		}
		if len(c.visitors) >= maxVisitorTotals {
			return nil
		}
	}
	v := &VisitorTotal{RunID: c.runID, Protocol: k.Protocol, DeviceID: k.DeviceID, IP: k.IP,
		Since: time.Now().UTC().Format(time.RFC3339Nano), FirstVersion: c.visitorVersion + 1}
	c.visitors[k] = v
	return v
}

func (c *Counters) markVisitorLocked(k visitorKey, v *VisitorTotal) {
	c.visitorVersion++
	v.Version = c.visitorVersion
	delete(c.visitorClean, k)
	c.visitorDirty[k] = true
}

// AckVisitorTotals makes only the exact committed snapshot eligible for eviction.
func (c *Counters) AckVisitorTotals(items []VisitorTotal) {
	if len(items) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, saved := range items {
		k := visitorKey{saved.Protocol, saved.DeviceID, saved.IP}
		if v := c.visitors[k]; v != nil && v.Version == saved.Version {
			c.visitorClean[k] = struct{}{}
			delete(c.visitorDirty, k)
		}
	}
}

func (c *Counters) noteVisitorLocked(s *Session, bytes uint64) {
	if net.ParseIP(s.IP) == nil {
		return
	}
	k := visitorKey{s.Protocol, s.DeviceID, s.IP}
	v := c.visitorLocked(k)
	if v == nil {
		c.droppedDetails++
		return
	}
	if !s.visitorCounted {
		v.Connections++
		s.visitorCounted = true
		v.Hidden = false
	}
	v.Bytes += bytes
	v.OS = s.OS
	v.Last = time.Now().Unix()
	c.markVisitorLocked(k, v)
}

func (c *Counters) VisitorTotals(protocol string, id int64) []VisitorTotal {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []VisitorTotal{}
	for k, v := range c.visitors {
		if k.Protocol == protocol && k.DeviceID == id {
			out = append(out, *v)
		}
	}
	return out
}

func (c *Counters) DrainVisitorTotals(limit int) []VisitorTotal {
	if c == nil || limit < 1 {
		return nil
	}
	if limit > 512 {
		limit = 512
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []VisitorTotal{}
	for k := range c.visitorDirty {
		out = append(out, *c.visitors[k])
		delete(c.visitorDirty, k)
		if len(out) == limit {
			break
		}
	}
	return out
}

func (c *Counters) RequeueVisitorTotals(items []VisitorTotal) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, v := range items {
		k := visitorKey{v.Protocol, v.DeviceID, v.IP}
		if current := c.visitors[k]; current != nil && current.Version == v.Version {
			if _, clean := c.visitorClean[k]; clean {
				continue
			}
			c.visitorDirty[k] = true
		}
	}
}

func (c *Counters) VisitorRunID() string {
	if c == nil {
		return ""
	}
	return c.runID
}
