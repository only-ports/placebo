package placebo

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/cryptobyte"
)

// parts returns the encrypted hello and the key shares of a ClientHello message.
func parts(t *testing.T, msg []byte) (ech []byte, shares map[uint16][]byte) {
	t.Helper()
	s := cryptobyte.String(msg)
	var body, skipped, exts cryptobyte.String
	if !s.Skip(1) || !s.ReadUint24LengthPrefixed(&body) || !body.Skip(34) || !body.ReadUint8LengthPrefixed(&skipped) ||
		!body.ReadUint16LengthPrefixed(&skipped) || !body.ReadUint8LengthPrefixed(&skipped) || !body.ReadUint16LengthPrefixed(&exts) {
		t.Fatal("not a ClientHello")
	}
	shares = map[uint16][]byte{}
	for !exts.Empty() {
		var id uint16
		var data, list, key cryptobyte.String
		if !exts.ReadUint16(&id) || !exts.ReadUint16LengthPrefixed(&data) {
			t.Fatal("bad extension")
		}
		switch id {
		case 0xfe0d:
			ech = data
		case 51:
			data.ReadUint16LengthPrefixed(&list)
			for !list.Empty() {
				var group uint16
				if !list.ReadUint16(&group) || !list.ReadUint16LengthPrefixed(&key) {
					t.Fatal("bad key share")
				}
				shares[group] = key
			}
		}
	}
	return ech, shares
}

// What a browser changes from one connection to the next has to change here too.
func TestHelloVaries(t *testing.T) {
	for _, b := range builtinBrowsers {
		t.Run(b.Family, func(t *testing.T) {
			const hybrid, x25519 = uint16(utls.X25519MLKEM768), uint16(utls.X25519)
			repeats := func(shares map[uint16][]byte) bool { return bytes.HasSuffix(shares[hybrid], shares[x25519]) }
			wantECH, wantShares := parts(t, b.Hello[5:])
			sizes, ciphers := map[int]int{}, map[uint16]int{}
			for range 200 {
				c, _ := net.Pipe()
				u, err := newUClient(c, &utls.Config{ServerName: "site.test"}, b)
				if err != nil {
					t.Fatal(err)
				}
				if err := u.BuildHandshakeState(); err != nil {
					t.Fatal(err)
				}
				ech, shares := parts(t, u.HandshakeState.Hello.Raw)
				if repeats(shares) != repeats(wantShares) {
					t.Fatal("the X25519 key is not used the way the browser does")
				}
				sizes[len(ech)]++
				ciphers[binary.BigEndian.Uint16(ech[3:])]++
				if key := ech[8:40]; key[31]&0x80 != 0 {
					t.Fatal("this cannot be a key")
				}
			}
			if sizes[len(wantECH)] == 0 || ciphers[binary.BigEndian.Uint16(wantECH[3:])] == 0 {
				t.Errorf("never looks like the capture: sizes %v, ciphers %v", sizes, ciphers)
			}
			t.Log("sizes", sizes, "ciphers", ciphers)
		})
	}
}
