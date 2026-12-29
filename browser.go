package placebo

import (
	"crypto/ecdh"
	cryptorand "crypto/rand"
	_ "embed"
	"errors"
	"math/rand/v2"
	"net"
	"slices"

	utls "github.com/refraction-networking/utls"
	"github.com/refraction-networking/utls/dicttls"
)

// Families of browsers that a client can look like. BrowserAuto uses one at a time
// and moves on to the next after a freeze. Several at once would be worse: a freeze
// takes the whole port, whoever has caused it.
const (
	BrowserAuto    = "auto"
	BrowserChrome  = "chrome"
	BrowserFirefox = "firefox"
)

// Browser is the first message of TLS captured from a real browser.
type Browser struct {
	Family  string // BrowserChrome or BrowserFirefox: they vary their messages differently
	Version int
	Hello   []byte // the whole TLS record with the ClientHello
}

type browser = Browser

//go:embed browsers/chrome159.bin
var chrome159 []byte

//go:embed browsers/firefox158.bin
var firefox158 []byte

// builtinBrowsers has the newest of every family first.
var builtinBrowsers = []browser{{BrowserChrome, 159, chrome159}, {BrowserFirefox, 158, firefox158}}

func knownBrowser(family string) bool {
	return family == BrowserAuto || family == BrowserChrome || family == BrowserFirefox
}

func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// newUClient sends the ClientHello of a browser with fresh keys.
func newUClient(c net.Conn, cfg *utls.Config, b browser) (*utls.UConn, error) {
	spec, err := (&utls.Fingerprinter{AllowBluntMimicry: true}).RawClientHello(b.Hello)
	if err != nil {
		return nil, err
	}
	chrome := b.Family == BrowserChrome
	for _, e := range spec.Extensions {
		switch e := e.(type) {
		// The extension still goes out. Without this uTLS refuses to export the keying
		// material that signatures are bound to.
		case *utls.RenegotiationInfoExtension:
			e.Renegotiation = utls.RenegotiateNever
		// The one list where uTLS would replay the captured GREASE value.
		case *utls.SignatureAlgorithmsExtension:
			for i, a := range e.SupportedSignatureAlgorithms {
				if isGREASE(uint16(a)) {
					e.SupportedSignatureAlgorithms[i] = utls.SignatureScheme(0x0a0a + 0x1010*rand.N(uint16(16)))
				}
			}
		// uTLS repeats the sizes and the cipher of the capture, browsers vary them.
		case *utls.GREASEEncryptedClientHelloExtension:
			key, err := ecdh.X25519().GenerateKey(cryptorand.Reader)
			if err != nil {
				return nil, err
			}
			e.EncapsulatedKey = key.PublicKey().Bytes() // random bytes are not always a key
			if chrome {
				e.CandidatePayloadLens = []uint16{128, 160, 192, 224}
			} else {
				e.CandidateCipherSuites = []utls.HPKESymmetricCipherSuite{
					{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
					{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_CHACHA20_POLY1305}}
			}
		}
	}
	if chrome {
		spec.Extensions = utls.ShuffleChromeTLSExtensions(slices.Clone(spec.Extensions))
	}
	u := utls.UClient(c, cfg, utls.HelloCustom)
	if err := u.ApplyPreset(spec); err != nil {
		return nil, err
	}
	if !chrome {
		reuseX25519(u)
	}
	return u, nil
}

// reuseX25519 offers one key both alone and next to ML-KEM, as Firefox does.
func reuseX25519(u *utls.UConn) {
	keys := u.HandshakeState.State13.KeyShareKeys
	for _, e := range u.Extensions {
		shares, ok := e.(*utls.KeyShareExtension)
		if !ok || keys.MlkemEcdhe == nil {
			continue
		}
		for i, s := range shares.KeyShares {
			if s.Group == utls.X25519 {
				shares.KeyShares[i].Data = keys.MlkemEcdhe.PublicKey().Bytes()
				keys.Ecdhe = keys.MlkemEcdhe
			}
		}
	}
}

// check finds out in advance whether the captured message can be used.
func (b Browser) check() error {
	if b.Family != BrowserChrome && b.Family != BrowserFirefox {
		return errors.New("unknown family of browsers: " + b.Family)
	}
	_, err := newUClient(nil, &utls.Config{ServerName: "example.com"}, b)
	return err
}
