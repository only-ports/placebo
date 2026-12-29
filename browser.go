package placebo

import (
	"crypto/ecdh"
	cryptorand "crypto/rand"
	_ "embed"
	"errors"
	"math/rand/v2"
	"net"
	"slices"
	"strconv"

	utls "github.com/refraction-networking/utls"
	"github.com/refraction-networking/utls/dicttls"
	"golang.org/x/net/http2/hpack"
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
			if err := freshECH(e, chrome); err != nil {
				return nil, err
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

// freshECH makes up the extension that browsers send when there is nothing to hide.
func freshECH(e *utls.GREASEEncryptedClientHelloExtension, chrome bool) error {
	key, err := ecdh.X25519().GenerateKey(cryptorand.Reader)
	if err != nil {
		return err
	}
	e.EncapsulatedKey = key.PublicKey().Bytes() // random bytes are not always a key
	if chrome {
		e.CandidatePayloadLens = []uint16{128, 160, 192, 224}
	} else {
		e.CandidateCipherSuites = []utls.HPKESymmetricCipherSuite{
			{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
			{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_CHACHA20_POLY1305}}
	}
	return nil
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

// clientWindows are for what comes down. A browser reports what it has read as often as
// this, but with these numbers a big transfer on a long way does not wait for the reports,
// and one stalled video does not take all the room of the connection.
var clientWindows = h2Windows{stream: 8 << 20, conn: 32 << 20, report: 3 << 20, reportConn: 15 << 19}

// h2Way asks for streams the way a browser does.
type h2Way struct {
	*h2Conn
	browser browser
	name    string
}

func (w *h2Way) open(cookie string) (asked, error) {
	s, err := w.h2Conn.open(w.browser.request(w.name, cookie))
	if err != nil {
		return nil, err
	}
	return s, nil
}

// request returns the headers of a request. Nobody but the server can read them, their
// length is what matters.
func (b Browser) request(host, cookie string) []hpack.HeaderField {
	version := strconv.Itoa(b.Version)
	h := func(name, value string) hpack.HeaderField { return hpack.HeaderField{Name: name, Value: value} }
	cookies := hpack.HeaderField{Name: "cookie", Value: cookieName + "=" + cookie, Sensitive: true} // each is used once
	if b.Family == BrowserFirefox {
		return []hpack.HeaderField{h(":method", "POST"), h(":path", "/"), h(":authority", host), h(":scheme", "https"),
			h("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:"+version+".0) Gecko/20100101 Firefox/"+version+".0"),
			h("accept", "*/*"), h("accept-language", "en-US,en;q=0.5"), h("accept-encoding", "gzip, deflate, br, zstd"),
			h("referer", "https://"+host+"/"), h("content-type", answerType), h("origin", "https://"+host), cookies,
			h("sec-fetch-dest", "empty"), h("sec-fetch-mode", "cors"), h("sec-fetch-site", "same-origin"), h("priority", "u=4"), h("te", "trailers")}
	}
	return []hpack.HeaderField{h(":method", "POST"), h(":authority", host), h(":scheme", "https"), h(":path", "/"),
		h("sec-ch-ua-platform", `"Windows"`),
		h("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/"+version+".0.0.0 Safari/537.36"),
		h("sec-ch-ua", `"Google Chrome";v="`+version+`", "Chromium";v="`+version+`", "Not)A;Brand";v="24"`),
		h("content-type", answerType), h("sec-ch-ua-mobile", "?0"), h("accept", "*/*"), h("origin", "https://"+host),
		h("sec-fetch-site", "same-origin"), h("sec-fetch-mode", "cors"), h("sec-fetch-dest", "empty"), h("referer", "https://"+host+"/"),
		h("accept-encoding", "gzip, deflate, br, zstd"), h("accept-language", "en-US,en;q=0.9"), cookies, h("priority", "u=1, i")}
}

// check finds out in advance whether the captured message can be used.
func (b Browser) check() error {
	if b.Family != BrowserChrome && b.Family != BrowserFirefox {
		return errors.New("unknown family of browsers: " + b.Family)
	}
	_, err := newUClient(nil, &utls.Config{ServerName: "example.com"}, b)
	return err
}
