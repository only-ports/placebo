package placebo

import (
	"net"
	"runtime"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
)

// packetSocket is the socket under QUIC. It gives QUIC what it needs to pass many packets
// to the kernel at once, and lets some gather when they come quickly: being woken up for
// each one costs more than to decrypt it.
type packetSocket struct {
	*net.UDPConn
	batch     *ipv4.PacketConn
	connected bool   // to a server, so packets go there without an address
	watch     *watch // may be nil

	// Used by the reader only.
	last time.Time
	flow float64 // packets in a millisecond, lately
	more bool    // the last read has not taken everything
}

const (
	// Packets in a millisecond. When more of them come, many are there each time anyway, and a pause, which may take
	// twice as long as it should, would be enough to fill the buffer of the socket.
	gatherFrom, gatherTo = 3, 25
	gatherFor            = 500 * time.Microsecond

	// Everywhere else, on Android too, ReadBatch returns one packet at a time. A pause before each of them
	// would only limit the speed.
	readsMany = runtime.GOOS == "linux"
)

func newPacketSocket(c *net.UDPConn, connected bool, w *watch) *packetSocket {
	return &packetSocket{UDPConn: c, batch: ipv4.NewPacketConn(c), connected: connected, watch: w}
}

// ReadBatch is called by QUIC where the system can read many packets at once.
func (s *packetSocket) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	if readsMany && len(ms) > 1 && !s.more && s.flow > gatherFrom && s.flow < gatherTo {
		time.Sleep(gatherFor)
	}
	n, err := s.batch.ReadBatch(ms, flags)
	s.more = n == len(ms)
	now := time.Now()
	passed := max(now.Sub(s.last).Seconds()*1000, 0.01)
	s.last = now
	weight := min(passed/4, 1) // of the last few milliseconds
	s.flow += (float64(n)/passed - s.flow) * weight
	if s.watch != nil {
		for i := range n {
			s.watch.got(ms[i].N)
		}
	}
	return n, err
}

func (s *packetSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	n, from, err := s.UDPConn.ReadFrom(p)
	if n > 0 && s.watch != nil {
		s.watch.got(n)
	}
	return n, from, err
}

func (s *packetSocket) WriteMsgUDP(b, oob []byte, to *net.UDPAddr) (int, int, error) {
	if s.watch != nil {
		s.watch.sent(len(b))
	}
	if s.connected {
		to = nil
	}
	return s.UDPConn.WriteMsgUDP(b, oob, to)
}

func (s *packetSocket) WriteTo(p []byte, to net.Addr) (int, error) {
	if !s.connected {
		return s.UDPConn.WriteTo(p, to)
	}
	if s.watch != nil {
		s.watch.sent(len(p))
	}
	return s.Write(p)
}

// SyscallConn is here to say that QUIC may use the socket itself.
func (s *packetSocket) SyscallConn() (syscall.RawConn, error) { return s.UDPConn.SyscallConn() }
