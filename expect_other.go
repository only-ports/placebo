//go:build unix && !linux

package placebo

func (c *batchConn) expect(uintptr, int) {}
