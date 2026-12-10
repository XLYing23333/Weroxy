package listenaddr

import (
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"time"
)

// Listener remembers accept failures so readiness reflects the serving loop.
type Listener struct {
	net.Listener
	failed atomic.Bool
}

func ListenTCP(address string) (*Listener, error) {
	ln, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	return &Listener{Listener: ln}, nil
}

func Failed(ln net.Listener) bool {
	l, ok := ln.(*Listener)
	return ok && l.failed.Load()
}

func (l *Listener) Accept() (net.Conn, error) {
	for delay := 5 * time.Millisecond; ; delay = min(2*delay, time.Second) {
		conn, err := l.Listener.Accept()
		l.failed.Store(err != nil)
		if err == nil {
			return conn, nil
		}
		var temporary net.Error
		if !(errors.As(err, &temporary) && temporary.Temporary()) &&
			!errors.Is(err, syscall.ENOBUFS) && !errors.Is(err, syscall.ENOMEM) {
			return nil, err
		}
		time.Sleep(delay)
	}
}
