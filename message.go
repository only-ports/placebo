package placebo

import (
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http2/hpack"
)

// Version is the newest version of the protocol that this package speaks, see docs/protocol.md.
// With ReasonVersion it tells which side has to be updated.
const Version = 2

const (
	newestVersion = Version
	oldestVersion = 2
)

const (
	cookieName   = "sid"
	bindingLabel = "EXPORTER-placebo"
	bindingSize  = 32
	maxHost      = 253
	maxCheck     = 1 << 20 // bytes that a check may ask for
)

type kind byte

const (
	kindTCP   kind = 1
	kindUDP   kind = 2
	kindCheck kind = 3
	kindGoOn  kind = 4 // a stream that is open already moves here
)

const (
	optionSize     = 1
	optionStream   = 2   // the name of a stream, which it can be moved by
	optionFaster   = 3   // the client has measured that a stream is better off where it wants to go on
	optionRequired = 128 // options from here on can not be skipped
)

// request asks the server for a stream.
type request struct {
	version byte
	kind    kind
	host    string // a name or an address, empty for a check
	port    uint16
	size    uint32 // of the answer to a check
	stream  streamID
	faster  bool // where a stream goes on
}

// streamID is what a client calls a stream: random bytes. With them it can ask to go on
// with the stream in another connection.
type streamID [16]byte

func (k kind) hasTarget() bool { return k == kindTCP || k == kindUDP }

// newRequest reads an address the way net.Dial does.
func newRequest(network, address string) (request, error) {
	r := request{version: newestVersion}
	switch network {
	case "tcp":
		r.kind = kindTCP
	case "udp":
		r.kind = kindUDP
	default:
		return r, net.UnknownNetworkError(network)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return r, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return r, &net.AddrError{Err: "invalid port", Addr: address}
	}
	r.host, r.port = host, uint16(n)
	if !validHost(host) {
		return r, &net.AddrError{Err: "invalid host", Addr: address}
	}
	return r, nil
}

func (r request) network() string {
	if r.kind == kindUDP {
		return "udp"
	}
	return "tcp"
}

func (r request) address() string { return net.JoinHostPort(r.host, strconv.Itoa(int(r.port))) }

// validHost keeps out what could mean something else to a resolver, a log or
// another proxy behind the server.
func validHost(host string) bool {
	if len(host) == 0 || len(host) > maxHost {
		return false
	}
	if strings.Contains(host, ":") {
		ip, err := netip.ParseAddr(host)
		return err == nil && ip.Zone() == ""
	}
	for _, c := range []byte(host) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

const requestHead = 1 + len(keyID{}) // the part that all versions share

// seal returns the value of the cookie and the signature, which the answer covers.
func (r request) seal(key Key, binding []byte) (cookie string, signature []byte) {
	id := key.id()
	b := append([]byte{r.version}, id[:]...)
	b = append(b, byte(r.kind))
	b = binary.BigEndian.AppendUint16(b, r.port)
	b = append(b, byte(len(r.host)))
	b = append(b, r.host...)
	if r.kind == kindCheck {
		b = append(b, optionSize, 0, 4)
		b = binary.BigEndian.AppendUint32(b, r.size)
	}
	if r.stream != (streamID{}) {
		b = append(b, optionStream, 0, byte(len(r.stream)))
		b = append(b, r.stream[:]...)
	}
	if r.faster {
		b = append(b, optionFaster, 0, 0)
	}
	signature = key.sign([]byte("placebo request"), binding, b)
	return b64.EncodeToString(append(b, signature...)), signature
}

// sealedRequest is a request before its signature is checked.
type sealedRequest struct {
	id        keyID
	signed    []byte
	signature []byte
}

// sealedIn finds the request in the headers of a visitor.
func sealedIn(fields []hpack.HeaderField) (sealedRequest, bool) {
	post, value := false, ""
	for _, f := range fields {
		switch f.Name {
		case ":method":
			post = f.Value == http.MethodPost
		case "cookie":
			cookies, _ := http.ParseCookie(f.Value)
			for _, c := range cookies {
				if c.Name == cookieName && value == "" {
					value = c.Value
				}
			}
		}
	}
	if !post {
		return sealedRequest{}, false
	}
	raw, err := b64.DecodeString(value)
	if err != nil || len(raw) < requestHead+signatureSize {
		return sealedRequest{}, false
	}
	cut := len(raw) - signatureSize
	return sealedRequest{id: keyID(raw[1:requestHead]), signed: raw[:cut], signature: raw[cut:]}, true
}

func (s sealedRequest) valid(key Key, binding []byte) bool {
	return hmac.Equal(s.signature, key.sign([]byte("placebo request"), binding, s.signed))
}

func (s sealedRequest) version() byte { return s.signed[0] }

var errMalformed = errors.New("malformed request")

// open reads the request, or returns an Error with what to answer. The signature
// and the version have been checked before.
func (s sealedRequest) open() (request, error) {
	r := request{version: s.version()}
	b := s.signed[requestHead:]
	if len(b) < 4 {
		return r, because(ReasonMalformed, errMalformed)
	}
	r.kind, r.port = kind(b[0]), binary.BigEndian.Uint16(b[1:])
	if r.kind < kindTCP || r.kind > kindGoOn {
		return r, because(ReasonUnsupported, errors.New("unknown kind of request"))
	}
	size := int(b[3])
	if b = b[4:]; len(b) < size {
		return r, because(ReasonMalformed, errMalformed)
	}
	r.host, b = string(b[:size]), b[size:]
	if aimed := r.kind.hasTarget(); aimed == (r.host == "") || aimed == (r.port == 0) || aimed && !validHost(r.host) {
		return r, because(ReasonMalformed, errMalformed)
	}
	for len(b) > 0 {
		if len(b) < 3 {
			return r, because(ReasonMalformed, errMalformed)
		}
		number, size := b[0], int(binary.BigEndian.Uint16(b[1:]))
		if b = b[3:]; len(b) < size {
			return r, because(ReasonMalformed, errMalformed)
		}
		value := b[:size]
		b = b[size:]
		switch {
		case number == optionSize && r.kind == kindCheck:
			if size != 4 {
				return r, because(ReasonMalformed, errMalformed)
			}
			if r.size = binary.BigEndian.Uint32(value); r.size > maxCheck {
				return r, because(ReasonMalformed, errMalformed)
			}
		case number == optionStream && r.kind != kindCheck:
			if size != len(r.stream) {
				return r, because(ReasonMalformed, errMalformed)
			}
			r.stream = streamID(value)
		case number == optionFaster && r.kind == kindGoOn:
			if size != 0 {
				return r, because(ReasonMalformed, errMalformed)
			}
			r.faster = true
		case number >= optionRequired:
			return r, because(ReasonUnsupported, errors.New("unknown option"))
		}
	}
	if r.kind == kindGoOn && r.stream == (streamID{}) {
		return r, because(ReasonMalformed, errMalformed)
	}
	return r, nil
}

const answerHead = 3 // the part that all versions share

// sealAnswer returns the value of the cookie that proves to the client that the
// server knows its key. A nil error means that the target is connected.
func sealAnswer(key Key, binding, requestSignature []byte, err error) string {
	code := codeOK
	var ended time.Time
	if err != nil {
		code = codeFailed
		var e *Error
		if errors.As(err, &e) {
			code, ended = codeOf(e.Reason), e.Ended
		}
	}
	b := []byte{newestVersion, oldestVersion, code}
	if code == codeEnded {
		b = binary.BigEndian.AppendUint64(b, uint64(ended.Unix()))
	}
	return b64.EncodeToString(append(b, key.sign([]byte("placebo answer"), binding, requestSignature, b)...))
}

// answerType is what the answers say they are.
const answerType = "application/octet-stream"

// checkAnswer returns nil if the server knows the key and has connected the target.
func checkAnswer(fields []hpack.HeaderField, key Key, binding, requestSignature []byte) error {
	var raw []byte
	for _, f := range fields {
		if f.Name == "set-cookie" {
			if c, err := http.ParseSetCookie(f.Value); err == nil && c.Name == cookieName {
				raw, _ = b64.DecodeString(c.Value)
			}
		}
	}
	cut := len(raw) - signatureSize
	if cut < answerHead || !hmac.Equal(raw[cut:], key.sign([]byte("placebo answer"), binding, requestSignature, raw[:cut])) {
		return &Error{Reason: ReasonKey}
	}
	newest, oldest, code, details := raw[0], raw[1], raw[2], raw[answerHead:cut]
	switch code {
	case codeOK:
		return nil
	case codeVersion:
		return &Error{Reason: ReasonVersion, Oldest: int(oldest), Newest: int(newest)}
	case codeEnded:
		e := &Error{Reason: ReasonEnded}
		if len(details) >= 8 {
			e.Ended = time.Unix(int64(binary.BigEndian.Uint64(details)), 0)
		}
		return e
	}
	return &Error{Reason: reasonOf(code)}
}
