//go:build !unix

package placebo

import (
	"net"
	"sync"
)

func readPooled(c net.Conn, pool *sync.Pool, skip int, _ func(uintptr)) (*[]byte, int, error) {
	return readPlain(c, pool, skip)
}

func (c *batchConn) fill() (*[]byte, int, error) { return readPlain(c.Conn, &readBuffers, 0) }
