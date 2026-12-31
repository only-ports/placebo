package placebo

import (
	"net"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

// Where the system gives one packet at a time, waiting for more of them only slows the reader down.
func TestNoWaitForSinglePackets(t *testing.T) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	out, err := net.Dial("udp4", c.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	s := newPacketSocket(c, false, nil)
	ms := []ipv4.Message{{Buffers: [][]byte{make([]byte, 100)}}}
	const bursts, packets = 10, 50 // few enough for the buffer of the socket
	var took time.Duration
	for range bursts {
		for range packets {
			if _, err := out.Write(make([]byte, 100)); err != nil {
				t.Fatal(err)
			}
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		start := time.Now()
		for range packets {
			if _, err := s.ReadBatch(ms, 0); err != nil {
				t.Fatal(err)
			}
		}
		took += time.Since(start)
	}
	if most := bursts * packets * gatherFor / 4; took > most {
		t.Errorf("%d packets that were there already took %v, more than %v", bursts*packets, took, most)
	}
}

// What is there already has to be read without a pause too, or the pause limits the speed.
func TestNoWaitForWhatIsThere(t *testing.T) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	out, err := net.Dial("udp4", c.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	s := newPacketSocket(c, false, nil)
	ms := make([]ipv4.Message, 4)
	for i := range ms {
		ms[i].Buffers = [][]byte{make([]byte, 100)}
	}
	const bursts, packets = 20, 80
	var took time.Duration
	for range bursts {
		for range packets {
			if _, err := out.Write(make([]byte, 100)); err != nil {
				t.Fatal(err)
			}
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		start := time.Now()
		for got := 0; got < packets; {
			n, err := s.ReadBatch(ms, 0)
			if err != nil {
				t.Fatal(err)
			}
			got += n
		}
		took += time.Since(start)
	}
	if most := bursts * packets / 4 * gatherFor / 4; took > most {
		t.Errorf("%d packets that were there already took %v, more than %v", bursts*packets, took, most)
	}
}
