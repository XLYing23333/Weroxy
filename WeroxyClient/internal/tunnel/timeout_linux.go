package tunnel

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

const userTimeout = 30 * time.Second

// Bound unacknowledged writes to the immediate TCP peer. Application-level
// deadlines still apply through relays and on kernels without this option.
func setUserTimeout(conn net.Conn) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(userTimeout.Milliseconds()))
	})
}
