package placebo

import (
	"encoding/binary"
	"io"
	"net"
)

// opening is what may go to the server before it has answered.
type opening interface {
	sendEarly(w *frameWriter, answered <-chan struct{}) bool // tells whether something has gone
	wasSent()                                                // the server has it
}

// greeting is a connection of an application whose first TLS record goes to the
// server together with the request for a stream. That saves a round trip on every
// connection. Nothing but a handshake may go so early: the request is repeated if
// the connection turns out to be frozen, and a handshake is harmless to repeat.
type greeting struct {
	net.Conn
	ready chan struct{} // closed when the rest is known
	first []byte
	hello int // size of the handshake record at the start of first, 0 if it is something else
	err   error
}

func greet(c net.Conn) *greeting {
	g := &greeting{Conn: c, ready: make(chan struct{})}
	go func() {
		defer close(g.ready)
		const head = 5 // type, version, length
		buf := make([]byte, head+16<<10)
		n := 0
		for n < len(buf) && g.err == nil {
			var k int
			k, g.err = c.Read(buf[n:])
			n += k
			if n > 0 && buf[0] != 22 || n > 1 && buf[1] != 3 {
				break
			}
			if n >= head {
				if size := head + int(binary.BigEndian.Uint16(buf[3:])); n >= size {
					g.hello = size
					break
				}
			}
		}
		g.first = buf[:n]
	}()
	return g
}

// Read returns what did not go early.
func (g *greeting) Read(p []byte) (int, error) {
	<-g.ready
	if len(g.first) > 0 {
		n := copy(p, g.first)
		g.first = g.first[n:]
		return n, nil
	}
	if g.err != nil {
		return 0, g.err
	}
	return g.Conn.Read(p)
}

// sendEarly writes the handshake unless the server answers before it comes.
func (g *greeting) sendEarly(w *frameWriter, answered <-chan struct{}) bool {
	select {
	case <-g.ready:
	case <-answered:
		return false
	}
	if g.hello == 0 {
		return false
	}
	_, err := w.Write(g.first[:g.hello])
	return err == nil
}

func (g *greeting) wasSent() { g.first = g.first[g.hello:] }

// sendRest sends what did not go early, until the application has nothing more to say.
func (g *greeting) sendRest(w *frameWriter) error {
	<-g.ready
	if len(g.first) > 0 {
		if _, err := w.Write(g.first); err != nil {
			return err
		}
		g.first = nil
	}
	if g.err == io.EOF {
		return nil
	}
	if g.err != nil {
		return g.err
	}
	_, err := w.ReadFrom(g.Conn)
	return err
}
