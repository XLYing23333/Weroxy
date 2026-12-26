package webui

import (
	"context"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"weroxy/server/internal/metrics"
	"weroxy/server/internal/storage/sqlite"
)

type banRequest struct {
	Scope       string   `json:"scope"`
	Device      string   `json:"device"`
	Listen      string   `json:"listen"`
	Action      string   `json:"action"`
	CIDR        string   `json:"cidr"`
	CIDRs       []string `json:"cidrs"`
	TTLSeconds  *int     `json:"ttl_sec"`
	Permanent   *bool    `json:"permanent"`
	ConfirmSelf bool     `json:"confirm_self"`
	Reason      string   `json:"reason"`
}

func banKey(scope, device, listen string) (string, error) {
	if scope == "global" && device == "" && listen == "" {
		return "", nil
	}
	return policyKey(scope, device, listen)
}

// Proxy validation runs before the API. Never read forwarding headers here.
func matchesSource(remote, cidr string) bool {
	ip, err := netip.ParseAddr(loginSource(remote))
	if err != nil {
		return false
	}
	return sourcePrefix(cidr).Contains(ip)
}

func sourcePrefix(cidr string) netip.Prefix {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return netip.Prefix{}
	}
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p
}

func (a *api) ban(w http.ResponseWriter, r *http.Request) {
	var body banRequest
	if a.read(r, &body) != nil {
		writeError(w, 400, "bad_json")
		return
	}
	key, err := banKey(body.Scope, body.Device, body.Listen)
	body.Reason = strings.TrimSpace(body.Reason)
	if err != nil || (body.Action != "ban" && body.Action != "allow") || (body.Scope == "global" && body.Action != "ban") ||
		utf8.RuneCountInString(body.Reason) > 160 || strings.IndexFunc(body.Reason, unicode.IsControl) >= 0 {
		writeError(w, 400, "invalid")
		return
	}
	limit := sqlite.MaxBanSeconds
	if body.Action == "allow" {
		limit = 24 * 60 * 60
	}
	if (body.Permanent != nil && *body.Permanent != (body.TTLSeconds == nil)) ||
		(body.TTLSeconds != nil && (*body.TTLSeconds < 60 || *body.TTLSeconds > limit)) {
		writeError(w, 400, "invalid_ttl")
		return
	}
	cidrs, source := []string{body.CIDR}, "web"
	if body.CIDRs != nil {
		if body.CIDR != "" || len(body.CIDRs) == 0 || len(body.CIDRs) > 256 || body.Action != "ban" {
			writeError(w, 400, "invalid")
			return
		}
		cidrs, source = body.CIDRs, "batch"
	}
	for i, cidr := range cidrs {
		if ip, err := netip.ParseAddr(strings.TrimSpace(cidr)); err == nil && ip.Zone() == "" {
			ip = ip.Unmap()
			cidr = netip.PrefixFrom(ip, ip.BitLen()).String()
			cidrs[i] = cidr
		}
		if body.Action == "ban" && !body.ConfirmSelf && matchesSource(r.RemoteAddr, cidr) {
			writeError(w, 409, "source_match")
			return
		}
	}
	result, ok := a.mutateConfig(w, r, "policy", true, body, func(ctx context.Context) error {
		ttl := body.TTLSeconds
		if body.Action == "ban" && ttl == nil && body.Permanent == nil {
			settings, err := a.db.BanSettings(ctx)
			if err != nil {
				return err
			}
			ttl = settings.DefaultSeconds
		}
		var expires *time.Time
		if ttl != nil {
			at := time.Now().UTC().Add(time.Duration(*ttl) * time.Second)
			expires = &at
		}
		rule := sqlite.AccessRule{Scope: body.Scope, Key: key, Action: body.Action, ExpiresAt: expires, Source: source, Reason: body.Reason}
		if err := a.db.AddAccessRules(ctx, rule, cidrs); err != nil {
			return err
		}
		return a.db.RecordAudit(ctx, "access_rule_add", "success", body.Scope+" count="+strconv.Itoa(len(cidrs)))
	})
	if ok {
		writeJSON(w, 200, mutationBody(result, map[string]any{"ok": true, "count": len(cidrs)}))
	}
}

func (a *api) saveBanSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Permanent  *bool `json:"permanent"`
		TTL        *int  `json:"ttl_sec"`
		Escalate   *bool `json:"escalate"`
		Multiplier int   `json:"multiplier"`
	}
	if a.read(r, &body) != nil || body.Permanent == nil || body.Escalate == nil || body.Multiplier < 2 || body.Multiplier > 10 {
		writeError(w, 400, "invalid")
		return
	}
	if *body.Permanent != (body.TTL == nil) || body.TTL != nil && (*body.TTL < 60 || *body.TTL > sqlite.MaxBanSeconds || *body.TTL%60 != 0) {
		writeError(w, 400, "invalid_ttl")
		return
	}
	settings := sqlite.BanSettings{DefaultSeconds: body.TTL, Escalate: *body.Escalate, Multiplier: body.Multiplier}
	result, ok := a.mutateConfig(w, r, "ui", true, body, func(ctx context.Context) error {
		if err := a.db.SetBanSettings(ctx, settings); err != nil {
			return err
		}
		return a.db.RecordAudit(ctx, "ban_settings", "success", "")
	})
	if ok {
		writeJSON(w, 200, mutationBody(result, map[string]any{"ok": true}))
	}
}

func (a *api) globalBans(w http.ResponseWriter, r *http.Request) {
	rules, err := a.db.ListAccessRules(r.Context())
	if err != nil {
		writeError(w, 500, "invalid")
		return
	}
	writeJSON(w, 200, map[string]any{"rules": globalBanRows(rules)})
}

func globalBanRows(rules []sqlite.AccessRule) []map[string]any {
	var globals []sqlite.AccessRule
	for _, rule := range rules {
		if rule.Scope == "global" && rule.Action == "ban" {
			globals = append(globals, rule)
		}
	}
	return rulesFor(globals, "")
}

// Visitors are grouped by device. A forward-specific rule still permits
// visits to other forwards on that device.
func bannedVisitors(items []metrics.Visitor, rules []sqlite.AccessRule, device string) []string {
	blocked := []string{}
	if len(items) == 0 {
		return blocked
	}
	var networks []netip.Prefix
	for _, rule := range rules {
		if rule.Action != "ban" || !(rule.Scope == "global" || rule.Scope == "device" && rule.Key == device) {
			continue
		}
		if p := sourcePrefix(rule.CIDR); p.IsValid() {
			networks = append(networks, p)
		}
	}
	for _, item := range items {
		ip, err := netip.ParseAddr(item.IP)
		if err != nil {
			continue
		}
		for _, network := range networks {
			if network.Contains(ip.Unmap()) {
				blocked = append(blocked, item.IP)
				break
			}
		}
	}
	return blocked
}

func (a *api) banHistory(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	search := strings.TrimSpace(query.Get("q"))
	before, err := strconv.ParseInt(query.Get("before"), 10, 64)
	if len(search) > 256 || before < 0 || (query.Has("before") && err != nil) {
		writeError(w, 400, "invalid")
		return
	}
	items, err := a.db.BanHistory(r.Context(), before, search)
	if err != nil {
		writeError(w, 500, "invalid")
		return
	}
	var next int64
	if len(items) > 50 {
		items = items[:50]
		next = items[49].ID
	}
	writeJSON(w, 200, map[string]any{"items": items, "next": next})
}
