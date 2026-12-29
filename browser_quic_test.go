package placebo

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// opened is a first packet of a client, read as anybody on the way can do it.
type openedInitial struct {
	size, number, numberLen int
	pieces                  map[int][]byte // of the ClientHello by their places
	pings, padding          int
}

func quicLabel(t *testing.T, secret []byte, label string, n int) []byte {
	info := append(binary.BigEndian.AppendUint16(nil, uint16(n)), byte(6+len(label)))
	out, err := hkdf.Expand(sha256.New, secret, string(info)+"tls13 "+label+"\x00", n)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func readVarint(b []byte) (int, []byte) {
	n := 1 << (b[0] >> 6)
	v := int(b[0] & 0x3f)
	for _, x := range b[1:n] {
		v = v<<8 | int(x)
	}
	return v, b[n:]
}

func openInitial(t *testing.T, b []byte) openedInitial {
	t.Helper()
	if b[0]&0xf0 != 0xc0 || binary.BigEndian.Uint32(b[1:]) != 1 || b[5] != 8 || b[14] != 0 {
		t.Fatalf("not a first packet of Chrome: %x", b[:20])
	}
	initial, _ := hkdf.Extract(sha256.New, b[6:14], []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a})
	secret := quicLabel(t, initial, "client in", 32)
	token, rest := readVarint(b[15:])
	length, rest := readVarint(rest[token:])
	at := len(b) - len(rest)
	b = bytes.Clone(b[:at+length])
	mask := make([]byte, 16)
	hp, _ := aes.NewCipher(quicLabel(t, secret, "quic hp", 16))
	hp.Encrypt(mask, b[at+4:at+20])
	b[0] ^= mask[0] & 0x0f
	o := openedInitial{size: len(b), numberLen: int(b[0]&3) + 1, pieces: map[int][]byte{}}
	nonce := quicLabel(t, secret, "quic iv", 12)
	for i := range o.numberLen {
		b[at+i] ^= mask[1+i]
		o.number = o.number<<8 | int(b[at+i])
	}
	nonce[11] ^= byte(o.number)
	block, _ := aes.NewCipher(quicLabel(t, secret, "quic key", 16))
	gcm, _ := cipher.NewGCM(block)
	p, err := gcm.Open(nil, nonce, b[at+o.numberLen:], b[:at+o.numberLen])
	if err != nil {
		t.Fatal(err)
	}
	for len(p) > 0 {
		switch p[0] {
		case 0:
			o.padding++
			p = p[1:]
		case 1:
			o.pings++
			p = p[1:]
		case 6:
			var place, size int
			place, p = readVarint(p[1:])
			size, p = readVarint(p)
			o.pieces[place], p = p[:size], p[size:]
		default:
			t.Fatalf("a frame of type %d", p[0])
		}
	}
	return o
}

// The numbers here were seen in connections of Chrome 159.
func TestQUICLooksLikeChrome(t *testing.T) {
	seen := map[string]bool{}
	for range 20 {
		socket, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		c, err := NewClient(ClientConfig{Addresses: []string{"127.0.0.1:1"}, QUIC: []string{socket.LocalAddr().String()}, Name: "site.test", Key: NewKey()})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = c.Warm(t.Context()) }()
		var packets []openedInitial
		b := make([]byte, 2000)
		for range 2 {
			_ = socket.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, _, err := socket.ReadFrom(b)
			if err != nil {
				t.Fatal(err)
			}
			packets = append(packets, openInitial(t, b[:n]))
		}
		c.Close()
		socket.Close()
		hello := map[int]byte{}
		for i, p := range packets {
			if p.size != 1250 || p.number != i+1 || p.numberLen != i+1 || p.pings < 2 || p.pings > 10 {
				t.Errorf("packet %d: %d bytes, number %d in %d bytes, %d pings", i, p.size, p.number, p.numberLen, p.pings)
			}
			for place, piece := range p.pieces {
				for j, x := range piece {
					hello[place+j] = x
				}
			}
		}
		all := make([]byte, len(hello))
		for i, x := range hello {
			all[i] = x
		}
		if size := int(all[1])<<16 | int(all[2])<<8 | int(all[3]); size+4 != len(all) {
			t.Fatalf("%d bytes of a ClientHello of %d", len(all), size+4)
		}
		// The first packet has the beginning and the end, and that is half of it.
		half := 0
		for _, piece := range packets[0].pieces {
			half += len(piece)
		}
		if packets[0].pieces[0] == nil || max(half-len(all)/2, len(all)/2-half) > 4 {
			t.Errorf("%d bytes of %d in the first packet", half, len(all))
		}
		extensions := all[4+2+32+1+2+6+1+1+2:] // no session, three ciphers, no compression
		order := ""
		for e := extensions; len(e) > 0; {
			id, size := binary.BigEndian.Uint16(e), int(binary.BigEndian.Uint16(e[2:]))
			body := e[4 : 4+size]
			e = e[4+size:]
			order += string(rune(id))
			if id != 57 {
				continue
			}
			for q := body; len(q) > 0; {
				var key, n int
				key, q = readVarint(q)
				n, q = readVarint(q)
				value := q[:n]
				q = q[n:]
				order += string(rune(key % 1000))
				if key == quicVersions && (binary.BigEndian.Uint32(value[4:])&0x0f0f0f0f != 0x0a0a0a0a || !bytes.Equal(value[:4], value[8:])) {
					t.Errorf("versions %x", value)
				}
			}
		}
		seen[order] = true
	}
	if len(seen) < 19 {
		t.Errorf("only %d different orders in 20 connections", len(seen))
	}
}
