package placebo

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
)

var b64 = base64.RawURLEncoding

// Key is the secret shared by a server and one of its clients.
type Key [32]byte

// NewKey returns a random key.
func NewKey() Key {
	var k Key
	_, _ = rand.Read(k[:]) // never fails
	return k
}

// ParseKey reads the result of Key.Encode.
func ParseKey(text string) (Key, error) {
	var k Key
	if err := decode32((*[32]byte)(&k), text); err != nil {
		return Key{}, errors.New("a key has 43 letters, digits, - and _")
	}
	return k, nil
}

// Encode returns the key as text. It is a secret.
func (k Key) Encode() string { return b64.EncodeToString(k[:]) }

// String names the key without giving it away, so that it may stand in a log.
func (k Key) String() string {
	id := k.id()
	return "key " + hex.EncodeToString(id[:4])
}

// GoString keeps the key out of what %#v prints.
func (k Key) GoString() string { return k.String() }

// MarshalText makes a key a string in JSON.
func (k Key) MarshalText() ([]byte, error) { return []byte(k.Encode()), nil }

// UnmarshalText reads what MarshalText has written.
func (k *Key) UnmarshalText(text []byte) (err error) {
	*k, err = ParseKey(string(text))
	return err
}

type keyID [8]byte

// id lets a server find the key without trying all of them.
func (k Key) id() keyID {
	sum := sha256.Sum256(append([]byte("placebo key id"), k[:]...))
	return keyID(sum[:])
}

const signatureSize = sha256.Size

func (k Key) sign(parts ...[]byte) []byte {
	h := hmac.New(sha256.New, k[:])
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// Pin is SHA-256 of the public key of a certificate. A client with a pin does not
// ask the certificate authorities. The zero value means that there is no pin.
type Pin [32]byte

// PinOf returns the pin of a certificate. Renewing it with the same key keeps the pin.
func PinOf(cert *x509.Certificate) Pin { return sha256.Sum256(cert.RawSubjectPublicKeyInfo) }

// ParsePin reads the result of Pin.String. An empty text means no pin.
func ParsePin(text string) (Pin, error) {
	var p Pin
	if text == "" {
		return p, nil
	}
	if err := decode32((*[32]byte)(&p), text); err != nil {
		return Pin{}, errors.New("a pin has 43 letters, digits, - and _")
	}
	return p, nil
}

func (p Pin) String() string {
	if p == (Pin{}) {
		return ""
	}
	return b64.EncodeToString(p[:])
}

// MarshalText makes a pin a string in JSON.
func (p Pin) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// UnmarshalText reads what MarshalText has written.
func (p *Pin) UnmarshalText(text []byte) (err error) {
	*p, err = ParsePin(string(text))
	return err
}

func decode32(to *[32]byte, text string) error {
	raw, err := b64.Strict().DecodeString(text)
	if err != nil {
		return err
	}
	if len(raw) != len(to) {
		return errors.New("wrong length")
	}
	copy(to[:], raw)
	return nil
}
