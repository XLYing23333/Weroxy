package webui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"weroxy/server/internal/auth"
	"weroxy/server/internal/metrics"
	"weroxy/server/internal/storage/sqlite"
)

func TestManualBanLifecycle(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, err := sqlite.Open(filepath.Join(dir, "weroxy.db"), sqlite.DefaultQueue)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Bootstrap(ctx, auth.NewArgon(), "owner", []byte("test-only-passphrase")); err != nil {
		t.Fatal(err)
	}
	addr, err := Start(ctx, Options{DB: db, Addr: "127.0.0.1:0", DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	base := "http://" + addr + "/api/v1/"
	for _, path := range []string{"bans/history", "bans", "settings"} {
		res, err := client.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 401 {
			t.Fatal(path, res.StatusCode)
		}
	}
	postJSON(t, client, base+"auth/login", `{"username":"owner","password":"test-only-passphrase"}`)
	post := func(path, body, want string) {
		t.Helper()
		got := postJSON(t, client, base+path, body)
		if !strings.Contains(string(got), want) {
			t.Fatalf("%s want %s got %s", path, want, got)
		}
	}
	read := func(path string, v any) {
		t.Helper()
		res, err := client.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(v) != nil {
			t.Fatal(path, res.StatusCode)
		}
	}
	rules := func() []sqlite.AccessRule {
		t.Helper()
		rows, err := db.ListAccessRules(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	var settings struct {
		Bans sqlite.BanSettings `json:"bans"`
	}
	read("settings", &settings)
	if settings.Bans.DefaultSeconds != nil || settings.Bans.Escalate || settings.Bans.Multiplier != 2 {
		t.Fatal(settings)
	}
	const ok = `"ok":true`
	post("bans", `{"action":"ban","scope":"device","device":"box","cidr":"192.0.2.1/32","reason":"manual"}`, ok)
	var cidrs []string
	for i := 1; i <= 78; i++ {
		cidrs = append(cidrs, fmt.Sprintf("198.51.100.%d/32", i))
	}
	batch, _ := json.Marshal(map[string]any{"scope": "device", "device": "box", "action": "ban", "cidrs": cidrs, "reason": "check"})
	post("bans", string(batch), ok)
	if len(rules()) != 79 {
		t.Fatal("missing batch rules")
	}
	for _, r := range rules() {
		if r.ExpiresAt != nil {
			t.Fatal("manual ban expired")
		}
	}
	post("bans", `{"scope":"global","action":"ban","cidr":"127.0.0.1"}`, "source_match")
	post("bans", `{"scope":"global","action":"ban","cidrs":["192.0.2.1/32","127.0.0.0/8"]}`, "source_match")
	post("bans", `{"scope":"device","device":"box","action":"ban","cidrs":["192.0.2.2/32","192.0.2.1/32"]}`, "exists")
	if len(rules()) != 79 {
		t.Fatal("partial write")
	}
	for _, bad := range []string{`"permanent":false`, `"ttl_sec":0`, `"ttl_sec":59`, `"ttl_sec":31536001`, `"permanent":true,"ttl_sec":60`} {
		post("bans", `{"scope":"global","action":"ban","cidr":"192.0.2.0/24",`+bad+`}`, "invalid_ttl")
	}
	if out := putJSON(t, client, base+"settings/bans", `{"permanent":false,"ttl_sec":604800,"escalate":true,"multiplier":3}`); !strings.Contains(string(out), ok) {
		t.Fatal(string(out))
	}
	read("settings", &settings)
	if settings.Bans.DefaultSeconds == nil || *settings.Bans.DefaultSeconds != 604800 || !settings.Bans.Escalate || settings.Bans.Multiplier != 3 {
		t.Fatal(settings)
	}
	post("bans", `{"scope":"global","action":"ban","cidr":"127.0.0.1/32","confirm_self":true}`, ok)
	post("bans", `{"scope":"device","device":"box","action":"ban","cidr":"192.0.2.2/32","permanent":true}`, ok)
	post("bans", `{"scope":"forward","device":"box","listen":"127.0.0.1:29001","action":"ban","cidr":"2001:db8::/64","ttl_sec":2592000}`, ok)
	rows := rules()
	for i, ttl := range map[int]int{79: 604800, 81: 2592000} {
		if rows[i].ExpiresAt == nil || time.Until(*rows[i].ExpiresAt) < time.Duration(ttl-10)*time.Second {
			t.Fatal(rows[i])
		}
	}
	if rows[80].ExpiresAt != nil || rows[0].ExpiresAt != nil {
		t.Fatal("permanent ban changed")
	}
	var global struct {
		Rules []any `json:"rules"`
	}
	read("bans", &global)
	if len(global.Rules) != 1 {
		t.Fatal(global)
	}
	post("bans/delete", `{"scope":"device","device":"box","action":"ban","cidr":"192.0.2.1/32"}`, ok)
	if n, err := db.ExpireAccessRules(ctx, time.Now().Add(8*24*time.Hour)); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	var history struct {
		Items []sqlite.BanEvent `json:"items"`
		Next  int64             `json:"next"`
	}
	read("bans/history", &history)
	if len(history.Items) != 50 || history.Next == 0 || history.Items[0].Event != "expired" || history.Items[1].Event != "removed" || history.Items[1].Reason != "manual" {
		t.Fatal("incomplete lifecycle history")
	}
	read(fmt.Sprintf("bans/history?before=%d", history.Next), &history)
	if len(history.Items) != 34 || history.Next != 0 {
		t.Fatal(len(history.Items))
	}
	read("bans/history?q=manual", &history)
	if len(history.Items) != 2 || history.Items[0].Source != "web" {
		t.Fatal(history)
	}
	if out := putJSON(t, client, base+"settings/bans", `{"permanent":true,"escalate":false,"multiplier":2}`); !strings.Contains(string(out), ok) {
		t.Fatal(string(out))
	}
	if n, err := db.ExpireAccessRules(ctx, time.Now().Add(366*24*time.Hour)); err != nil || n != 1 || len(rules()) != 79 {
		t.Fatal(n, err)
	}
}

func TestSourceWarningUsesValidatedProxyIdentity(t *testing.T) {
	peers, _ := parseProxyPeers("192.0.2.5")
	for _, tc := range []struct {
		peer, xff, cidr string
		want            int
	}{
		{"192.0.2.5:9", "2001:db8::9", "2001:db8::/64", 409},
		{"192.0.2.5:9", "203.0.113.7", "::ffff:203.0.113.0/120", 409},
		{"192.0.2.5:9", "192.0.2.2, 192.0.2.3", "192.0.2.0/24", 400},
		{"198.51.100.7:9", "203.0.113.7", "198.51.100.0/24", 409},
		{"198.51.100.7:9", "203.0.113.7", "203.0.113.0/24", 200},
	} {
		r := httptest.NewRequest("POST", "/", nil)
		r.RemoteAddr = tc.peer
		r.Header.Set("X-Forwarded-For", tc.xff)
		w := httptest.NewRecorder()
		peers.handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if matchesSource(r.RemoteAddr, tc.cidr) {
				w.WriteHeader(409)
			}
		})).ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatal(tc, w.Code)
		}
	}
}

func TestRepeatedVerifiedLoginFailuresOnly(t *testing.T) {
	g := newLoginGuard()
	now := time.Now()
	g.now = func() time.Time { return now }
	const remote = "192.0.2.4:80"
	cycle := func(multiplier int, want time.Duration) {
		t.Helper()
		for i := 1; i <= loginFailures; i++ {
			if !g.allow("a", remote) {
				t.Fatal("premature limit")
			}
			start, end := g.failure("a", remote, multiplier)
			if i == loginFailures && end.Sub(start) != want {
				t.Fatalf("got %v want %v", end.Sub(start), want)
			}
		}
		if g.allow("a", remote) || !g.allow("b", remote) || !g.allow("a", "192.0.2.5:80") {
			t.Fatal("scope")
		}
		now = now.Add(want + time.Second)
	}
	cycle(0, loginBan)
	cycle(0, loginBan)
	cycle(3, loginBan)
	cycle(3, 3*loginBan)
	cycle(3, 9*loginBan)
	cycle(3, 9*loginBan)
	g.success("a", remote)
	cycle(3, loginBan)
	now = now.Add(8 * 24 * time.Hour)
	cycle(3, loginBan)
}

func TestVisitorBanScopeAndNetworks(t *testing.T) {
	items := []metrics.Visitor{{IP: "2001:db8::1"}, {IP: "192.0.2.4"}, {IP: "192.0.2.5"}}
	rules := []sqlite.AccessRule{
		{Scope: "global", Action: "ban", CIDR: "2001:db8::/64"},
		{Scope: "device", Key: "box", Action: "ban", CIDR: "::ffff:192.0.2.4/128"},
		{Scope: "forward", Key: "box|127.0.0.1:1234", Action: "ban", CIDR: "192.0.2.5/32"},
		{Scope: "device", Key: "other", Action: "ban", CIDR: "192.0.2.0/24"},
	}
	if blocked := bannedVisitors(items, rules, "box"); strings.Join(blocked, ",") != "2001:db8::1,192.0.2.4" {
		t.Fatal(blocked)
	}
	if len(globalBanRows(rules)) != 1 {
		t.Fatal("inherited rules")
	}
}
