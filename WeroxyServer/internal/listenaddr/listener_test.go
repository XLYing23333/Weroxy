package listenaddr

import (
	"errors"
	"net"
	"syscall"
	"testing"
)

type firstAcceptError struct {
	net.Listener
	err error
}

func (l *firstAcceptError) Accept() (net.Conn, error) {
	if l.err != nil {
		err := l.err
		l.err = nil
		return nil, err
	}
	return l.Listener.Accept()
}

func TestAcceptRetriesResourceFailureAndTracksTerminalFailure(t *testing.T) {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	l := &Listener{Listener: &firstAcceptError{tcp, &net.OpError{Op: "accept", Err: syscall.EMFILE}}}
	client, err := net.Dial("tcp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if Failed(l) {
		t.Fatal("listener did not recover")
	}
	tcp.Close()
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) || !Failed(l) {
		t.Fatal("terminal failure missing")
	}
}
