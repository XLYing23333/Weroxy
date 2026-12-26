package webui

import (
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

const (
	loginWindow   = 10 * time.Minute
	loginBan      = 30 * time.Minute
	loginFailures = 5
	loginCacheMax = 2048
)

type loginAttempt struct {
	first        time.Time
	last         time.Time
	blockedUntil time.Time
	failures     int
	verified     int
	level        int
	repeatUntil  time.Time
}

type loginGuard struct {
	mu       sync.Mutex
	attempts map[string]loginAttempt
	now      func() time.Time
	window   time.Duration
	ban      time.Duration
	failures int
}

func newLoginGuard() *loginGuard {
	return &loginGuard{attempts: make(map[string]loginAttempt), now: time.Now,
		window: loginWindow, ban: loginBan, failures: loginFailures}
}

// configure replaces the login limits without dropping existing attempts.
// Disabling the optional guard leaves the baseline login protection active.
func (g *loginGuard) configure(enabled bool, windowSec, failures, banSec int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !enabled {
		g.window, g.ban, g.failures = loginWindow, loginBan, loginFailures
		return
	}
	if windowSec < 30 || windowSec > 86400 || failures < 1 || failures > 100 || banSec < 60 || banSec > 30*86400 {
		return
	}
	g.window = time.Duration(windowSec) * time.Second
	g.ban = time.Duration(banSec) * time.Second
	g.failures = failures
}

func loginSource(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return "unknown"
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "unknown"
	}
	return ip.Unmap().String()
}

func (g *loginGuard) key(username, remote string) string {
	return username + "\x00" + loginSource(remote)
}

func (g *loginGuard) allow(username, remote string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	at, ok := g.attempts[g.key(username, remote)]
	if !ok {
		return true
	}
	now := g.now()
	if !now.Before(at.blockedUntil) && !now.Before(at.repeatUntil) && now.Sub(at.first) >= g.window {
		delete(g.attempts, g.key(username, remote))
		return true
	}
	return !now.Before(at.blockedUntil)
}

// Only a password mismatch against an existing administrator can advance a
// tier. The limit belongs to this account and IP, never to forwarded traffic.
func (a *api) loginFailure(r *http.Request, username string, mismatch bool) {
	source := loginSource(r.RemoteAddr)
	ip, err := netip.ParseAddr(source)
	multiplier := 0
	if mismatch && err == nil && !ip.IsUnspecified() && !a.proxies[ip] {
		if settings, err := a.db.BanSettings(r.Context()); err == nil && settings.Escalate {
			multiplier = settings.Multiplier
		}
	}
	start, end := a.loginGuard.failure(username, r.RemoteAddr, multiplier)
	if !end.IsZero() && multiplier > 0 {
		_ = a.db.RecordLoginBlock(r.Context(), source, start, end)
	}
}

func (g *loginGuard) failure(username, remote string, multiplier int) (start, end time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	key, now := g.key(username, remote), g.now()
	at, ok := g.attempts[key]
	if now.Before(at.blockedUntil) {
		return
	}
	if !ok || !at.blockedUntil.IsZero() || now.Sub(at.first) >= g.window {
		at.first, at.blockedUntil, at.failures, at.verified = now, time.Time{}, 0, 0
	}
	if multiplier == 0 || !now.Before(at.repeatUntil) {
		at.level = 0
	}
	at.failures++
	if multiplier > 0 {
		at.verified++
	}
	at.last = now
	if at.failures >= g.failures {
		duration := g.ban
		if at.verified >= g.failures {
			for i := 0; i < at.level; i++ {
				duration = min(30*24*time.Hour, duration*time.Duration(multiplier))
			}
			at.level = min(2, at.level+1)
			at.repeatUntil = now.Add(duration + 7*24*time.Hour)
		}
		at.blockedUntil = now.Add(duration)
		start, end = now, at.blockedUntil
	}
	if !ok && len(g.attempts) >= loginCacheMax {
		oldest := key
		earliest := now
		for item, state := range g.attempts {
			if !state.last.After(earliest) {
				oldest, earliest = item, state.last
			}
		}
		delete(g.attempts, oldest)
	}
	g.attempts[key] = at
	return
}

func (g *loginGuard) success(username, remote string) {
	g.mu.Lock()
	delete(g.attempts, g.key(username, remote))
	g.mu.Unlock()
}
