package placebo

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

func TestRequestAddresses(t *testing.T) {
	for _, address := range []string{"example.com:443", "1.2.3.4:53", "[2001:db8::1]:80", "a_b.example.:1"} {
		r, err := newRequest("tcp", address)
		if err != nil {
			t.Errorf("%s: %v", address, err)
			continue
		}
		cookie, _ := r.seal(Key{1}, nil)
		sealed, ok := sealedIn([]hpack.HeaderField{{Name: ":method", Value: "POST"}, {Name: "cookie", Value: "other=1; sid=" + cookie}})
		if !ok || !sealed.valid(Key{1}, nil) || sealed.valid(Key{2}, nil) || sealed.valid(Key{1}, []byte("another connection")) {
			t.Errorf("%s: the signature does not work", address)
		}
		if got, err := sealed.open(); err != nil || got != r || got.address() != address {
			t.Errorf("%s: %+v, %v", address, got, err)
		}
	}
	for _, address := range []string{"", "example.com", "example.com:0", "example.com:70000", "example.com:http", ":80", "a b:80",
		"a\nb:80", "[fe80::1%eth0]:80", "[bad:]:80", strings.Repeat("a", 254) + ":80"} {
		if r, err := newRequest("tcp", address); err == nil {
			t.Errorf("%q was accepted: %+v", address, r)
		}
	}
	if _, err := newRequest("unix", "/tmp/x"); err == nil {
		t.Error("an unknown network was accepted")
	}
}

func TestAnswers(t *testing.T) {
	key, binding, signature := NewKey(), []byte("binding"), []byte("signature")
	response := func(value string) []hpack.HeaderField {
		return []hpack.HeaderField{{Name: "set-cookie", Value: "lang=en"}, {Name: "set-cookie", Value: "sid=" + value + "; Path=/"}}
	}
	ended := time.Unix(1800000000, 0)
	for _, sent := range []error{nil, &Error{Reason: ReasonRefused}, &Error{Reason: ReasonEnded, Ended: ended}, errors.New("anything")} {
		r := response(sealAnswer(key, binding, signature, sent))
		err := checkAnswer(r, key, binding, signature)
		var e *Error
		switch want := ReasonOf(sent); {
		case sent == nil && err != nil, sent != nil && err == nil:
			t.Errorf("%v came as %v", sent, err)
		case sent != nil && want == "" && ReasonOf(err) != ReasonFailed, want != "" && ReasonOf(err) != want:
			t.Errorf("%v came as %v", sent, err)
		case want == ReasonEnded && (!errors.As(err, &e) || !e.Ended.Equal(ended)):
			t.Errorf("the date is lost: %v", err)
		}
		for name, err := range map[string]error{
			"another key":        checkAnswer(r, NewKey(), binding, signature),
			"another connection": checkAnswer(r, key, []byte("other"), signature),
			"another request":    checkAnswer(r, key, binding, []byte("other")),
		} {
			if ReasonOf(err) != ReasonKey {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
	for _, value := range []string{"", "abc", "!", strings.Repeat("A", 200)} {
		if err := checkAnswer(response(value), key, binding, signature); ReasonOf(err) != ReasonKey {
			t.Errorf("%q: %v", value, err)
		}
	}
	if err := checkAnswer(nil, key, binding, signature); ReasonOf(err) != ReasonKey {
		t.Error(err)
	}
}

func TestReasonsHaveCodes(t *testing.T) {
	for code, reason := range reasons {
		if codeOf(reason) != code || reasonOf(code) != reason {
			t.Errorf("%d and %s", code, reason)
		}
	}
	if reasonOf(200) == "" || codeOf(ReasonKey) != codeFailed {
		t.Error("unknown ones")
	}
}

func TestLinks(t *testing.T) {
	l := Link{Title: "Home & work", Addresses: []string{"203.0.113.1:443", "[2001:db8::1]:8443"}, Name: "example.com",
		Key: NewKey(), Pin: Pin{1, 2, 3}, Browser: BrowserFirefox}
	if got, err := ParseLink(" " + l.String() + "\n"); err != nil || !reflect.DeepEqual(got, l) {
		t.Errorf("%+v, %v", got, err)
	}
	key := l.Key.Encode()
	got, err := ParseLink("placebo://" + key + "@example.com?fp=netscape&new=1")
	want := Link{Addresses: []string{"example.com:443"}, Name: "example.com", Key: l.Key, Browser: BrowserAuto}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, %v", got, err)
	}
	if got, err := ParseLink("placebo://" + key + "@[2001:db8::1]?sni=example.com"); err != nil || got.Addresses[0] != "[2001:db8::1]:443" {
		t.Errorf("%+v, %v", got, err)
	}
	for _, text := range []string{"", "https://example.com", "placebo://example.com", "placebo://short@example.com",
		"placebo://" + key + "@", "placebo://" + key + "@:443", "placebo://" + key + "@example.com:0", "placebo://" + key + "@example.com:x",
		"placebo://" + key + "@example.com?pin=1", "placebo://" + key + "@example.com?at=:1", "placebo://" + key + "@example.com?sni=a%20b"} {
		_, err := ParseLink(text)
		if err == nil {
			t.Errorf("%q was accepted", text)
		} else if strings.Contains(err.Error(), key) {
			t.Errorf("the error gives the key away: %v", err)
		}
	}
}

func TestKeysAreNotPrinted(t *testing.T) {
	key := NewKey()
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if text := fmt.Sprintf(format, Access{Name: "a", Key: key}); strings.Contains(text, key.Encode()) || strings.Contains(text, fmt.Sprint([32]byte(key))) {
			t.Errorf("%s prints %s", format, text)
		}
	}
	data, err := json.Marshal(key)
	var back Key
	if err != nil || json.Unmarshal(data, &back) != nil || back != key {
		t.Errorf("%s %v", data, err)
	}
}

func FuzzRequest(f *testing.F) {
	for _, r := range []request{{version: 1, kind: kindTCP, host: "example.com", port: 443}, {version: 1, kind: kindCheck, size: 5},
		{version: 2, kind: kindGoOn, stream: streamID{1}}, {version: 2, kind: kindGoOn, stream: streamID{1}, faster: true}} {
		cookie, _ := r.seal(Key{}, nil)
		raw, _ := b64.DecodeString(cookie)
		f.Add(raw[:len(raw)-signatureSize])
	}
	f.Fuzz(func(t *testing.T, signed []byte) {
		if len(signed) < requestHead {
			return
		}
		r, err := sealedRequest{signed: signed}.open()
		if err != nil {
			if ReasonOf(err) == "" {
				t.Errorf("no reason: %v", err)
			}
			return
		}
		if !r.kind.hasTarget() {
			return
		}
		if again, err := newRequest(r.network(), r.address()); err != nil || again.host != r.host || again.port != r.port {
			t.Errorf("%+v is not an address: %v", r, err)
		}
	})
}

func FuzzFrames(f *testing.F) {
	var wire bytes.Buffer
	w := framesTo(&wire)
	_, _ = w.Write([]byte("hello"))
	_ = w.broken(ReasonFailed)
	f.Add(wire.Bytes())
	f.Add([]byte{0, 1, 0, 0, 'x', 0x40, 1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		if got, _ := io.ReadAll(framesFrom(bytes.NewReader(data))); len(got) > len(data) {
			t.Error("more than there was")
		}
		r := framesFrom(bytes.NewReader(data))
		buf := make([]byte, 10)
		for range len(data) + 1 {
			if _, err := r.readDatagram(buf); err != nil {
				return
			}
		}
		t.Error("never ends")
	})
}
