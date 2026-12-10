package webui

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Only exact TCP peer addresses are eligible to supply a client address.
type proxyPeers map[netip.Addr]bool

func loadProxyPeers(dataDir string) (proxyPeers, error) {
	if dataDir == "" {
		return nil, nil
	}
	path := filepath.Join(dataDir, "trusted-proxies")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 {
		return nil, errors.New("trusted-proxies must be a regular file of at most 4096 bytes")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseProxyPeers(string(data))
}

func parseProxyPeers(value string) (proxyPeers, error) {
	peers := proxyPeers{}
	if strings.TrimSpace(value) == "" {
		return peers, nil
	}
	for _, item := range strings.Split(value, ",") {
		ip, err := netip.ParseAddr(strings.TrimSpace(item))
		if err != nil || ip.Zone() != "" || ip.IsUnspecified() {
			return nil, fmt.Errorf("trusted-proxies requires explicit proxy IP addresses")
		}
		peers[ip.Unmap()] = true
	}
	return peers, nil
}

// Proxy sockets share the global listener budget. Concurrent requests still
// have a per-client budget, including long-lived dashboard streams.
func (peers proxyPeers) handler(next http.Handler) http.Handler {
	if len(peers) == 0 {
		return next
	}
	var mu sync.Mutex
	active := make(map[netip.Addr]int)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !peers[peer.Addr().Unmap()] {
			next.ServeHTTP(w, r)
			return
		}
		client := peer.Addr().Unmap()
		if values := r.Header.Values("X-Forwarded-For"); len(values) > 0 {
			ip, err := netip.ParseAddr(strings.TrimSpace(values[0]))
			if len(values) != 1 || err != nil || ip.Zone() != "" || ip.IsUnspecified() {
				http.Error(w, "invalid proxy client address", http.StatusBadRequest)
				return
			}
			client = ip.Unmap()
			r = r.Clone(r.Context())
			r.RemoteAddr = netip.AddrPortFrom(client, 0).String()
		}
		mu.Lock()
		if active[client] >= managementConnectionsPerIP {
			mu.Unlock()
			w.Header().Set("Retry-After", "1")
			http.Error(w, "client request budget exhausted", http.StatusTooManyRequests)
			return
		}
		active[client]++
		mu.Unlock()
		defer func() {
			mu.Lock()
			active[client]--
			if active[client] == 0 {
				delete(active, client)
			}
			mu.Unlock()
		}()
		next.ServeHTTP(w, r)
	})
}
