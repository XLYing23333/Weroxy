package tunnel

import (
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestDialSetsTCPUserTimeout(t *testing.T) {
	ln := listenTCP(t)
	r := &runner{opt: Options{Handshake: time.Second}}
	c, err := r.dial(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	raw, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var timeout int
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		timeout, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT)
	})
	if err != nil || sockErr != nil || timeout != 30000 {
		t.Fatalf("timeout=%d control=%v getsockopt=%v", timeout, err, sockErr)
	}
}
