package tunnel

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	wp "weroxy/client/internal/protocol/weroxy"
)

func TestControlRequiresMatchingPongAndReauthenticates(t *testing.T) {
	ln := listenTCP(t).(*net.TCPListener)
	token := bytes32(3)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		_ = Run(ctx, Options{
			Config: testConfig(ln.Addr().String()), Token: token,
			MinBackoff: 10 * time.Millisecond, PingEvery: 25 * time.Millisecond,
			ReadIdle: 300 * time.Millisecond, Handshake: time.Second,
		})
	}()
	accept := func() net.Conn {
		t.Helper()
		_ = ln.SetDeadline(time.Now().Add(2 * time.Second))
		c, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		return finishControl(t, c, token)
	}
	c := accept()
	// Replies delayed past several ticks must still match the original probe.
	var last uint64
	for range 5 {
		ping := readFrame(t, c)
		if ping.Type != wp.TypePing || ping.RequestID <= last {
			t.Fatal(ping)
		}
		last = ping.RequestID
		time.Sleep(75 * time.Millisecond)
		if err := writeFrame(c, wp.Frame{Type: wp.TypePong, RequestID: last}); err != nil {
			t.Fatal(err)
		}
	}
	probe := readFrame(t, c)
	if probe.Type != wp.TypePing || probe.RequestID <= last {
		t.Fatal(probe)
	}
	// Other authenticated traffic can continue during a one-way outage.
	go func() {
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, f := range []wp.Frame{
					{Type: wp.TypePing, RequestID: 1234},
					{Type: wp.TypePong, RequestID: last},
					{Type: wp.TypePong, RequestID: probe.RequestID, Body: []byte("invalid")},
				} {
					if writeFrame(c, f) != nil {
						return
					}
				}
			}
		}
	}()
	start := time.Now()
	reconnected := accept()
	if elapsed := time.Since(start); elapsed > time.Second || elapsed < 150*time.Millisecond {
		t.Fatalf("unexpected reconnect delay: %v", elapsed)
	}
	if got := readFrame(t, reconnected); got.Type != wp.TypePing {
		t.Fatal(got)
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("control loop did not stop")
	}
}

func TestBlockedWriteClosesBothDirectionsAndCountsOnlyWrites(t *testing.T) {
	for _, upload := range []bool{true, false} {
		target, local := net.Pipe()
		data, remote := net.Pipe()
		defer local.Close()
		defer remote.Close()
		r := &runner{opt: Options{WriteTimeout: 100 * time.Millisecond, HalfCloseIdle: time.Second}}
		done := make(chan struct{})
		go func() { r.splice(target, data); close(done) }()
		from, to := local, remote
		if !upload {
			from, to = to, from
		}
		_ = from.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := from.Write([]byte("message")); err != nil {
			t.Fatal(err)
		}
		if string(readN(t, to, 3)) != "mes" {
			t.Fatal("partial write")
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("blocked write retained a worker")
		}
		if r.up.Load()+r.down.Load() != 3 || (r.up.Load() == 3) != upload {
			t.Fatal(r.snapshot())
		}
		for _, c := range []net.Conn{local, remote} {
			if _, err := c.Read(make([]byte, 1)); err != io.EOF {
				t.Fatal(err)
			}
		}
	}
}

func TestHalfCloseTimeoutOnlyAfterFINAndResetsOnProgress(t *testing.T) {
	ln := listenTCP(t)
	pair := func() (*net.TCPConn, *net.TCPConn) {
		peer, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { peer.Close(); conn.Close() })
		return conn.(*net.TCPConn), peer.(*net.TCPConn)
	}
	target, local := pair()
	data, remote := pair()
	const idle = 200 * time.Millisecond
	r := &runner{opt: Options{WriteTimeout: 100 * time.Millisecond, HalfCloseIdle: idle}}
	done := make(chan struct{})
	go func() { r.splice(target, data); close(done) }()
	time.Sleep(idle + 50*time.Millisecond)
	if _, err := remote.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := remote.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = local.SetReadDeadline(time.Now().Add(time.Second))
	if b, err := io.ReadAll(local); err != nil || string(b) != "request" {
		t.Fatalf("request=%q err=%v", b, err)
	}
	for range 5 {
		time.Sleep(65 * time.Millisecond)
		if _, err := local.Write([]byte("reply")); err != nil {
			t.Fatal(err)
		}
		if string(readN(t, remote, 5)) != "reply" {
			t.Fatal("response truncated")
		}
	}
	select {
	case <-done:
		t.Fatal("active half-closed connection expired")
	case <-time.After(idle / 2):
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("idle half-closed session retained")
	}
}
