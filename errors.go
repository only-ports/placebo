package placebo

import (
	"errors"
	"fmt"
	"time"
)

// Reason tells why something did not work. The texts are codes for programs and
// do not change; what to show to people is up to the program.
type Reason string

// Reasons told by the server, after it has checked the key.
const (
	ReasonVersion     Reason = "version-unsupported" // see Error.Oldest and Error.Newest
	ReasonEnded       Reason = "access-ended"        // see Error.Ended
	ReasonUnsupported Reason = "request-unsupported"
	ReasonMalformed   Reason = "request-malformed"
	ReasonForbidden   Reason = "address-forbidden"
	ReasonUnreachable Reason = "address-unreachable"
	ReasonRefused     Reason = "connection-refused"
	ReasonNoName      Reason = "name-not-found"
	ReasonTimeout     Reason = "address-timeout"
	ReasonBusy        Reason = "too-many-flows"
	ReasonFailed      Reason = "server-failed"
)

// Reasons found by the client itself.
const (
	ReasonKey         Reason = "key-unknown"        // the server treats us like a stranger
	ReasonCertificate Reason = "certificate-wrong"  // somebody is in the middle, or the server was reinstalled
	ReasonServer      Reason = "server-unreachable" // none of its addresses works
	ReasonBroken      Reason = "stream-broken"      // data was lost on the way
)

// Codes of the reasons in an answer, see docs/protocol.md.
const (
	codeOK byte = iota
	codeVersion
	codeEnded
	codeUnsupported
	codeMalformed
	codeForbidden
	codeUnreachable
	codeRefused
	codeNoName
	codeTimeout
	codeBusy
	codeFailed
)

var reasons = map[byte]Reason{
	codeVersion: ReasonVersion, codeEnded: ReasonEnded, codeUnsupported: ReasonUnsupported,
	codeMalformed: ReasonMalformed, codeForbidden: ReasonForbidden, codeUnreachable: ReasonUnreachable,
	codeRefused: ReasonRefused, codeNoName: ReasonNoName, codeTimeout: ReasonTimeout, codeBusy: ReasonBusy,
	codeFailed: ReasonFailed,
}

func reasonOf(code byte) Reason {
	if r, ok := reasons[code]; ok {
		return r
	}
	return Reason(fmt.Sprintf("code-%d", code)) // from a newer server
}

func codeOf(r Reason) byte {
	for code, known := range reasons {
		if known == r {
			return code
		}
	}
	return codeFailed
}

// Error is an error with a Reason.
type Error struct {
	Reason Reason

	Ended          time.Time // with ReasonEnded: since when
	Oldest, Newest int       // with ReasonVersion: what the server speaks

	Err error // the cause, if there is one
}

func (e *Error) Error() string {
	if e.Err != nil {
		return string(e.Reason) + ": " + e.Err.Error()
	}
	return string(e.Reason)
}

func (e *Error) Unwrap() error { return e.Err }

// ReasonOf returns the reason of an error, or an empty one if it has none.
func ReasonOf(err error) Reason {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}

func because(r Reason, err error) error { return &Error{Reason: r, Err: err} }
