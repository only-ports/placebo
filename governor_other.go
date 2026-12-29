//go:build !linux

package placebo

import "net"

func newGovernor(net.Conn) *governor { return nil }
