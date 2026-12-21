//go:build !linux

package tunnel

import "net"

func setUserTimeout(net.Conn) {}
