package metrics

import "sort"

func (c *Counters) removeActiveVisitor(s *Session) {
	k := visitorKey{s.Protocol, s.DeviceID, s.IP}
	if c.activeVisitors[k] <= 1 {
		delete(c.activeVisitors, k)
	} else {
		c.activeVisitors[k]--
	}
}

// FillVisitorActivity reads one counter per visible row, independent of session count.
func (c *Counters) FillVisitorActivity(protocol string, deviceID int64, page []Visitor) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range page {
		n := c.activeVisitors[visitorKey{protocol, deviceID, page[i].IP}]
		page[i].ActiveConnections, page[i].Active = n, n > 0
	}
}

// DeviceVisitors isolates protocols and stable IDs and never changes accounting.
func (c *Counters) DeviceVisitors(protocol string, deviceID int64) []Visitor {
	if c == nil {
		return []Visitor{}
	}
	c.mu.Lock()
	grouped := map[string]*Visitor{}
	for _, s := range c.sessions {
		if s.Protocol != protocol || s.DeviceID != deviceID || s.IP == "" || s.VisitorHidden {
			continue
		}
		r := grouped[s.IP]
		if r == nil {
			r = &Visitor{IP: s.IP, OS: s.OS}
			grouped[s.IP] = r
		}
		if r.OS == "" {
			r.OS = s.OS
		}
		r.Connections++
		r.Bytes += s.Up + s.Down
		r.Active = r.Active || s.Active
		if s.Active {
			r.ActiveConnections++
		}
		if s.Last.Unix() > r.Last {
			r.Last = s.Last.Unix()
		}
	}
	c.mu.Unlock()
	out := make([]Visitor, 0, len(grouped))
	for _, r := range grouped {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last > out[j].Last })
	return out
}

// DeleteVisitors marks existing bounded details only; any new session reappears.
func (c *Counters) DeleteVisitors(protocol string, deviceID int64, ips []string) (deleted, active []string, hidden []VisitorTotal) {
	deleted = []string{}
	active = []string{}
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	requested, busy := make(map[string]bool, len(ips)), make(map[string]bool, len(ips))
	for _, ip := range ips {
		requested[ip] = true
	}
	for _, session := range c.sessions {
		if session.Protocol == protocol && session.DeviceID == deviceID && requested[session.IP] && session.Active {
			busy[session.IP] = true
		}
	}
	for _, session := range c.sessions {
		if session.Protocol == protocol && session.DeviceID == deviceID && requested[session.IP] && !busy[session.IP] {
			session.VisitorHidden = true
		}
	}
	for _, ip := range ips {
		if busy[ip] {
			active = append(active, ip)
		} else {
			k := visitorKey{protocol, deviceID, ip}
			if v := c.visitorLocked(k); v != nil {
				v.Hidden = true
				c.markVisitorLocked(k, v)
				hidden = append(hidden, *v)
			}
			deleted = append(deleted, ip)
		}
	}
	return
}

func (c *Counters) RenameDevice(protocol string, id int64, name string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.sessions {
		if s.Protocol == protocol && s.DeviceID == id {
			s.Device = name
			c.markDirtyLocked(s)
		}
	}
}
