package placebo

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
)

const linkScheme = "placebo"

// Link holds everything a client needs to know about a server.
type Link struct {
	Title     string
	Addresses []string // host:port of the same server, best first
	QUIC      []string // host:port for HTTP/3, may be empty
	Name      string   // in TLS
	Key       Key
	Pin       Pin    // the zero value means the usual check of the certificate
	Browser   string // one of Browsers or BrowserAuto
}

// ParseLink reads the result of Link.String. Errors do not repeat the link, because
// it holds a secret.
func ParseLink(text string) (Link, error) {
	u, err := url.Parse(strings.TrimSpace(text))
	if err != nil || u.Scheme != linkScheme || u.User == nil {
		return Link{}, errors.New("this is not a " + linkScheme + ":// link")
	}
	l := Link{Title: u.Fragment, Browser: BrowserAuto}
	if l.Key, err = ParseKey(u.User.Username()); err != nil {
		return Link{}, err
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return Link{}, errors.New("the parameters of the link are damaged")
	}
	if l.Pin, err = ParsePin(q.Get("pin")); err != nil {
		return Link{}, err
	}
	for _, a := range append([]string{u.Host}, q["at"]...) {
		if a, err = fullAddress(a); err != nil {
			return Link{}, err
		}
		l.Addresses = append(l.Addresses, a)
	}
	for _, a := range q["h3"] {
		if a, err = fullAddress(a); err != nil {
			return Link{}, err
		}
		l.QUIC = append(l.QUIC, a)
	}
	if l.Name = q.Get("sni"); l.Name == "" {
		l.Name = u.Hostname()
	}
	if !validHost(l.Name) {
		return Link{}, errors.New("the link has a wrong server name")
	}
	if fp := q.Get("fp"); knownBrowser(fp) {
		l.Browser = fp
	}
	return l, nil
}

// fullAddress adds the usual port to an address without one.
func fullAddress(a string) (string, error) {
	host, port, err := net.SplitHostPort(a)
	if err != nil {
		host, port = strings.TrimSuffix(strings.TrimPrefix(a, "["), "]"), "443"
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 || !validHost(host) {
		return "", errors.New("the link has a wrong address")
	}
	return net.JoinHostPort(host, port), nil
}

// String returns the link as one line. It holds a secret.
func (l Link) String() string {
	q := url.Values{"sni": {l.Name}}
	if l.Pin != (Pin{}) {
		q.Set("pin", l.Pin.String())
	}
	if l.Browser != "" && l.Browser != BrowserAuto {
		q.Set("fp", l.Browser)
	}
	if len(l.QUIC) > 0 {
		q["h3"] = l.QUIC
	}
	u := url.URL{Scheme: linkScheme, User: url.User(l.Key.Encode()), Fragment: l.Title}
	if len(l.Addresses) > 0 {
		u.Host = l.Addresses[0]
		q["at"] = l.Addresses[1:]
	}
	u.RawQuery = q.Encode()
	return u.String()
}
