//go:build !unix

package placebo

func (c *batchConn) fill() (*[]byte, int, error) { return readPlain(c.Conn) }
