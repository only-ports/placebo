//go:build !unix

package placebo

import "net"

func readPooled(c net.Conn) (*[]byte, int, error) { return readPlain(c) }
