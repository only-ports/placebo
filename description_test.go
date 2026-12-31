package placebo_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/only-ports/placebo"
	"golang.org/x/net/http2"
)

// This file checks docs/protocol.md: the client below is written from the page and uses nothing of the library.
// If it stops working, either the library has broken the protocol or the page is out of date.

const (
	kindTCP   = 1
	kindUDP   = 2
	kindCheck = 3
	kindGoOn  = 4

	frameData    = 0
	frameControl = 1

	controlNothing = 0
	controlBroken  = 1
	controlMoved   = 2

	maxContent = 16380
)

var (
	errWebsite = errors.New("the website has answered")
	errBroken  = errors.New("the stream is broken")
)

// A plainClient is one connection to the server.
type plainClient struct {
	key     []byte
	binding []byte
	http    *http2.ClientConn
}

func dialTLS(address string, pin [32]byte, protocol string) (*tls.Conn, error) {
	return tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", address, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{protocol},
		ServerName:         "example.com",
		InsecureSkipVerify: true, // the pin is checked instead
		VerifyConnection: func(state tls.ConnectionState) error {
			if sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != pin {
				return errors.New("wrong pin")
			}
			return nil
		},
	})
}

func bindingOf(conn *tls.Conn) ([]byte, error) {
	state := conn.ConnectionState()
	return state.ExportKeyingMaterial("EXPORTER-placebo", nil, 32)
}

func connect(address string, pin [32]byte, key []byte) (*plainClient, error) {
	conn, err := dialTLS(address, pin, "h2")
	if err != nil {
		return nil, err
	}
	binding, err := bindingOf(conn)
	if err != nil {
		return nil, err
	}
	h, err := new(http2.Transport).NewClientConn(conn)
	return &plainClient{key, binding, h}, err
}

func sign(key []byte, parts ...[]byte) []byte {
	mac := hmac.New(sha256.New, key)
	for _, part := range parts {
		mac.Write(part)
	}
	return mac.Sum(nil)
}

type option struct {
	number byte
	value  []byte
}

func requestStart(version byte, key []byte) []byte {
	id := sha256.Sum256(append([]byte("placebo key id"), key...))
	return append([]byte{version}, id[:8]...)
}

func requestMessage(key []byte, kind byte, host string, port uint16, options ...option) []byte {
	m := append(requestStart(2, key), kind)
	m = binary.BigEndian.AppendUint16(m, port)
	m = append(m, byte(len(host)))
	m = append(m, host...)
	for _, o := range options {
		m = append(m, o.number)
		m = binary.BigEndian.AppendUint16(m, uint16(len(o.value)))
		m = append(m, o.value...)
	}
	return m
}

func checkMessage(key []byte, size uint32) []byte {
	return requestMessage(key, kindCheck, "", 0, option{1, binary.BigEndian.AppendUint32(nil, size)})
}

// sealRequest returns the value of the cookie and the signature, which the answer depends on.
func sealRequest(key, binding, message []byte) (cookie string, signature []byte) {
	signature = sign(key, []byte("placebo request"), binding, message)
	return base64.RawURLEncoding.EncodeToString(slices.Concat(message, signature)), signature
}

type plainAnswer struct {
	newest, oldest, code byte
	details              []byte
}

func openAnswer(key, binding, requestSignature []byte, cookie string) (plainAnswer, error) {
	raw, err := base64.RawURLEncoding.DecodeString(cookie)
	if err != nil || len(raw) < 3+32 {
		return plainAnswer{}, errWebsite
	}
	message, signature := raw[:len(raw)-32], raw[len(raw)-32:]
	if !hmac.Equal(signature, sign(key, []byte("placebo answer"), binding, requestSignature, message)) {
		return plainAnswer{}, errWebsite
	}
	return plainAnswer{message[0], message[1], message[2], message[3:]}, nil
}

// A plainStream is one proxied TCP connection or UDP flow.
type plainStream struct {
	request *io.PipeWriter
	*frameReader
}

// open sends a request. The target can be used if the code of the answer is 0.
func (c *plainClient) open(ctx context.Context, message []byte) (*plainStream, plainAnswer, error) {
	cookie, signature := sealRequest(c.key, c.binding, message)
	body, request := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, "POST", "https://example.com/", body)
	if err != nil {
		return nil, plainAnswer{}, err
	}
	req.Header.Set("Cookie", "sid="+cookie)
	resp, err := c.http.RoundTrip(req)
	if err != nil {
		return nil, plainAnswer{}, err
	}
	for _, cookie := range resp.Cookies() {
		if resp.StatusCode != 200 || cookie.Name != "sid" {
			continue
		}
		answer, err := openAnswer(c.key, c.binding, signature, cookie.Value)
		return &plainStream{request, &frameReader{body: resp.Body}}, answer, err
	}
	return nil, plainAnswer{}, errWebsite
}

func appendFrame(b []byte, kind uint16, content []byte, padding int) []byte {
	b = binary.BigEndian.AppendUint16(b, kind<<14|uint16(len(content)))
	b = binary.BigEndian.AppendUint16(b, uint16(padding))
	b = append(b, content...)
	return append(b, make([]byte, padding)...)
}

func (s *plainStream) send(content []byte) error {
	_, err := s.request.Write(appendFrame(nil, frameData, content, 100))
	return err
}

// closeWrite tells that this side has nothing more to send.
func (s *plainStream) closeWrite() { s.request.Close() }

type frameSize struct {
	kind             uint16
	content, padding int
}

type frameReader struct {
	body io.Reader
	code int         // why the other side has broken the stream, if it said so
	seen []frameSize // all frames so far

	mayMove, moved bool // the other side goes on in another connection
}

// next returns the content of the next data frame, and io.EOF only after a clean end.
func (r *frameReader) next() ([]byte, error) {
	for {
		var header [4]byte
		if _, err := io.ReadFull(r.body, header[:]); err == io.EOF {
			return nil, io.EOF
		} else if err != nil {
			return nil, errBroken
		}
		first := binary.BigEndian.Uint16(header[:])
		padding := int(binary.BigEndian.Uint16(header[2:]))
		kind, length := first>>14, int(first&0x3fff)
		if kind > frameControl || length > maxContent || padding > 0x3fff {
			return nil, errBroken
		}
		content := make([]byte, length+padding)
		if _, err := io.ReadFull(r.body, content); err != nil {
			return nil, errBroken
		}
		content = content[:length]
		r.seen = append(r.seen, frameSize{kind, length, padding})
		switch {
		case kind == frameData:
			return content, nil
		case length == 0:
			return nil, errBroken
		case content[0] == controlBroken:
			if length > 1 {
				r.code = int(content[1])
			}
			return nil, errBroken
		case content[0] == controlMoved:
			if !r.mayMove {
				return nil, errBroken
			}
			r.moved = true
		}
	}
}

// read returns exactly n bytes of a TCP stream.
func (r *frameReader) read(n int) ([]byte, error) {
	var all []byte
	for len(all) < n {
		content, err := r.next()
		if err != nil {
			return all, err
		}
		all = append(all, content...)
	}
	return all, nil
}

func (r *frameReader) readAll() ([]byte, error) {
	var all []byte
	for {
		content, err := r.next()
		if err == io.EOF {
			return all, nil
		} else if err != nil {
			return all, err
		}
		all = append(all, content...)
	}
}

// The server under test and what it connects to

type testServer struct {
	address string
	pin     [32]byte
	key     []byte
}

func (s testServer) connect(t *testing.T) *plainClient { return s.connectAs(t, s.key) }

func (s testServer) connectAs(t *testing.T, key []byte) *plainClient {
	t.Helper()
	c, err := connect(s.address, s.pin, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.http.Close() })
	return c
}

func newKey() placebo.Key {
	var key placebo.Key
	rand.Read(key[:])
	return key
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// serve starts a server with one key. The config may be changed before.
func serve(t *testing.T, change func(*placebo.ServerConfig)) testServer {
	t.Helper()
	certificateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := placebo.PinOfKey(certificateKey)
	if err != nil {
		t.Fatal(err)
	}
	key := newKey()
	config := placebo.ServerConfig{
		TLS:    &tls.Config{GetCertificate: placebo.SelfSigned(certificateKey, "example.com")},
		Access: []placebo.Access{{Name: "test", Key: key}},
		Site:   http.HandlerFunc(website),
		Dial: func(ctx context.Context, _, network, address string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, address)
		},
	}
	if change != nil {
		change(&config)
	}
	server, err := placebo.NewServer(config)
	if err != nil {
		t.Fatal(err)
	}
	l := listen(t)
	go server.Serve(l)
	t.Cleanup(func() { server.Close() })
	return testServer{l.Addr().String(), pin, key[:]}
}

// website shows what has reached it, so that a request changed on the way is noticed.
func website(w http.ResponseWriter, r *http.Request) {
	var body []byte
	if r.ContentLength > 0 { // the body of a stream may never end
		body, _ = io.ReadAll(r.Body)
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Set-Cookie", "visited=1")
	w.WriteHeader(http.StatusAccepted)
	fmt.Fprintln(w, r.Method, r.URL, r.Host, r.Proto, r.ContentLength)
	for _, name := range slices.Sorted(maps.Keys(r.Header)) {
		fmt.Fprintln(w, name, r.Header[name])
	}
	w.Write(body)
}

// plainSite serves the same website without Placebo.
func plainSite(t *testing.T) testServer {
	s := httptest.NewUnstartedServer(http.HandlerFunc(website))
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	return testServer{
		address: s.Listener.Addr().String(),
		pin:     sha256.Sum256(s.Certificate().RawSubjectPublicKeyInfo),
	}
}

func host(address string) (string, uint16) {
	h, p, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(p)
	return h, uint16(port)
}

func (s testServer) target(kind byte, address string) []byte {
	h, p := host(address)
	return requestMessage(s.key, kind, h, p)
}

func echoTCP(t *testing.T) string {
	l := listen(t)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	return l.Addr().String()
}

func echoUDP(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buffer := make([]byte, 1<<16)
		for {
			n, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			conn.WriteTo(buffer[:n], from)
		}
	}()
	return conn.LocalAddr().String()
}

func timeout(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func (c *plainClient) mustOpen(t *testing.T, message []byte) *plainStream {
	t.Helper()
	s, answer, err := c.open(timeout(t), message)
	if err != nil {
		t.Fatal(err)
	}
	if answer.code != 0 {
		t.Fatalf("code %d", answer.code)
	}
	return s
}

func (s *plainStream) mustEcho(t *testing.T, text string) {
	t.Helper()
	if err := s.send([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.read(len(text)); err != nil || string(got) != text {
		t.Fatalf("got %q, %v instead of %q", got, err, text)
	}
}

// Tests

func TestDescribedTCP(t *testing.T) {
	server := serve(t, nil)
	s := server.connect(t).mustOpen(t, server.target(kindTCP, echoTCP(t)))
	data := make([]byte, 1<<20)
	rand.Read(data)
	go func() {
		for part := range slices.Chunk(data, maxContent) {
			s.send(part)
		}
		s.closeWrite()
	}()
	// The echo goes on after our end, so the directions end one by one.
	got, err := s.readAll()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("got %d other bytes instead of %d", len(got), len(data))
	}
}

func TestDescribedUDP(t *testing.T) {
	server := serve(t, nil)
	s := server.connect(t).mustOpen(t, server.target(kindUDP, echoUDP(t)))
	for _, datagram := range []string{"one", "", "three", strings.Repeat("x", 1400), ""} {
		if err := s.send([]byte(datagram)); err != nil {
			t.Fatal(err)
		}
		got, err := s.next()
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != datagram {
			t.Fatalf("got %d bytes %.10q instead of %d", len(got), got, len(datagram))
		}
	}
}

func TestDescribedCheck(t *testing.T) {
	server := serve(t, nil)
	c := server.connect(t)
	for _, size := range []uint32{0, 1, 300000, 1048576} {
		s := c.mustOpen(t, checkMessage(server.key, size))
		s.closeWrite()
		got, err := s.readAll()
		if err != nil {
			t.Fatalf("%d bytes: %v", size, err)
		}
		if !bytes.Equal(got, make([]byte, size)) {
			t.Fatalf("got %d bytes instead of %d zeros", len(got), size)
		}
	}
}

// Every direction starts with padding, small frames get more of it.
func TestDescribedPadding(t *testing.T) {
	server := serve(t, nil)
	c := server.connect(t)
	small := c.mustOpen(t, server.target(kindTCP, echoTCP(t)))
	for range 12 {
		small.mustEcho(t, "hello")
	}
	large := c.mustOpen(t, checkMessage(server.key, 1<<20))
	large.closeWrite()
	if _, err := large.readAll(); err != nil {
		t.Fatal(err)
	}
	for name, seen := range map[string][]frameSize{"small": small.seen, "large": large.seen} {
		if len(seen) < 8 {
			t.Fatalf("%s: only %d frames", name, len(seen))
		}
		paddings := map[int]bool{}
		for i, f := range seen[:8] {
			least, most := 64, 1087
			if f.content >= 4096 {
				least, most = 0, 255
			}
			if f.padding < least || f.padding > most {
				t.Errorf("%s: frame %d has %d bytes and %d of padding", name, i, f.content, f.padding)
			}
			paddings[f.padding] = true
		}
		if len(paddings) == 1 {
			t.Errorf("%s: the padding is always the same", name)
		}
	}
}

func TestDescribedRefusals(t *testing.T) {
	closed := listen(t)
	closed.Close()
	ended := time.Now().Add(-time.Hour).Truncate(time.Second)
	endedKey := newKey()
	server := serve(t, func(config *placebo.ServerConfig) {
		config.Access = append(config.Access, placebo.Access{Name: "old", Key: endedKey, Until: ended})
		tuning := placebo.DefaultServerTuning()
		tuning.Dial = 200 * time.Millisecond
		tuning.Flows = 1
		config.Tuning = &tuning
		dial := config.Dial
		config.Dial = func(ctx context.Context, access, network, address string) (net.Conn, error) {
			switch name, _ := host(address); name {
			case "forbidden.test":
				return nil, &placebo.Error{Reason: placebo.ReasonForbidden}
			case "unreachable.test":
				return nil, &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH)}
			case "unknown.test":
				return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
			case "slow.test":
				<-ctx.Done()
				return nil, ctx.Err()
			case "failed.test":
				return nil, &placebo.Error{Reason: placebo.ReasonFailed}
			}
			return dial(ctx, access, network, address)
		}
	})
	c := server.connect(t)
	c.mustOpen(t, server.target(kindUDP, echoUDP(t))) // stays open and takes the only flow

	key := server.key
	size := binary.BigEndian.AppendUint32(nil, 1000)
	cases := []struct {
		name    string
		code    byte
		message []byte
	}{
		{"version 3", 1, append(requestStart(3, key), 0xff)},
		{"version 0", 1, append(requestStart(0, key), 0xff)},
		{"unknown kind", 3, requestMessage(key, 5, "a.test", 1)},
		{"required option", 3, requestMessage(key, kindTCP, "a.test", 1, option{128, nil})},
		{"cut host", 4, requestMessage(key, kindTCP, "a.test", 1)[:15]},
		{"nothing after the key id", 4, requestStart(2, key)},
		{"cut option", 4, append(requestMessage(key, kindTCP, "a.test", 1), 1, 0)},
		{"long option", 4, append(requestMessage(key, kindTCP, "a.test", 1), 100, 0, 2, 'x')},
		{"no host", 4, requestMessage(key, kindTCP, "", 1)},
		{"short option of a check", 4, requestMessage(key, kindCheck, "", 0, option{1, size[2:]})},
		{"too much to check", 4, checkMessage(key, 1048577)},
		{"forbidden", 5, requestMessage(key, kindTCP, "forbidden.test", 1)},
		{"unreachable", 6, requestMessage(key, kindTCP, "unreachable.test", 1)},
		{"refused", 7, server.target(kindTCP, closed.Addr().String())},
		{"unknown name", 8, requestMessage(key, kindTCP, "unknown.test", 1)},
		{"slow", 9, requestMessage(key, kindTCP, "slow.test", 1)},
		{"second flow", 10, server.target(kindUDP, echoUDP(t))},
		{"failed", 11, requestMessage(key, kindTCP, "failed.test", 1)},
	}
	for _, tc := range cases {
		s, answer, err := c.open(timeout(t), tc.message)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if answer.code != tc.code || answer.newest != 2 || answer.oldest != 2 {
			t.Errorf("%s: got %+v instead of code %d", tc.name, answer, tc.code)
		}
		if body, err := io.ReadAll(s.body); len(body) > 0 || err != nil {
			t.Errorf("%s: %d bytes after a refusal, %v", tc.name, len(body), err)
		}
	}

	// The version comes before the end of the access, and that before the rest.
	old := server.connectAs(t, endedKey[:])
	_, answer, err := old.open(timeout(t), requestMessage(endedKey[:], 4, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if answer.code != 2 || len(answer.details) < 8 || int64(binary.BigEndian.Uint64(answer.details)) != ended.Unix() {
		t.Errorf("ended access: got %+v", answer)
	}
	if _, answer, err = old.open(timeout(t), requestStart(3, endedKey[:])); err != nil || answer.code != 1 {
		t.Errorf("ended access with another version: got %+v, %v", answer, err)
	}
}

// visit returns everything a visitor can see of a response, except for the time.
func visit(t *testing.T, server testServer, protocol, method string, cookie func(binding []byte) string) string {
	t.Helper()
	conn, err := dialTLS(server.address, server.pin, protocol)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	binding, err := bindingOf(conn)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(method, "https://example.com/", strings.NewReader("a body"))
	if value := cookie(binding); value != "" {
		req.Header.Set("Cookie", value)
	}
	var transport http.RoundTripper
	if protocol == "h2" {
		transport, err = new(http2.Transport).NewClientConn(conn)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		transport = &http.Transport{
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil },
		}
	}
	return see(t, transport, req)
}

func see(t *testing.T, transport http.RoundTripper, req *http.Request) string {
	t.Helper()
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	resp.Header.Del("Date")
	return fmt.Sprintln(resp.Proto, resp.Status, resp.Header, resp.ContentLength, resp.Trailer) + string(body)
}

func TestDescribedStranger(t *testing.T) {
	server := serve(t, nil)
	target := server.target(kindTCP, echoTCP(t))
	sealed := func(key []byte) func([]byte) string {
		return func(binding []byte) string {
			value, _ := sealRequest(key, binding, target)
			return "sid=" + value
		}
	}
	fixed := func(cookie string) func([]byte) string {
		return func([]byte) string { return cookie }
	}
	foreign := newKey()
	other := server.connect(t)
	copied, _ := sealRequest(server.key, other.binding, target)
	short := base64.RawURLEncoding.EncodeToString(requestStart(2, server.key))

	cases := []struct {
		name, protocol, method string
		cookie                 func(binding []byte) string
	}{
		{"no cookie", "h2", "POST", fixed("")},
		{"another cookie", "h2", "POST", fixed("lang=en")},
		{"empty cookie", "h2", "POST", fixed("sid=")},
		{"garbage", "h2", "POST", fixed("sid=!garbage!")},
		{"short cookie", "h2", "POST", fixed("sid=" + short)},
		{"random cookie", "h2", "POST", fixed("sid=" + strings.Repeat("Qk", 60))},
		{"foreign key", "h2", "POST", sealed(foreign[:])},
		{"known id, foreign signature", "h2", "POST", func(binding []byte) string {
			value, _ := sealRequest(foreign[:], binding, target)
			return "sid=" + value
		}},
		{"copied from another connection", "h2", "POST", fixed("sid=" + copied)},
		{"GET", "h2", "GET", sealed(server.key)},
		{"HTTP/1.1", "http/1.1", "POST", sealed(server.key)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The same visit to a plain web server shows what it has to look like.
			var binding []byte
			got := visit(t, server, tc.protocol, tc.method, func(b []byte) string {
				binding = b
				return tc.cookie(b)
			})
			want := visit(t, plainSite(t), tc.protocol, tc.method, func([]byte) string { return tc.cookie(binding) })
			if got != want {
				t.Errorf("a stranger sees\n%s\ninstead of\n%s", got, want)
			}
		})
	}

	// The copied cookie is good where it belongs.
	other.mustOpen(t, target).mustEcho(t, "hello")
}

func TestDescribedSecondKey(t *testing.T) {
	second := newKey()
	server := serve(t, func(config *placebo.ServerConfig) {
		config.Access = append(config.Access, placebo.Access{Name: "second", Key: second})
	})
	target := server.target(kindTCP, echoTCP(t))
	c := server.connect(t)
	first := c.mustOpen(t, target)

	guest := *c
	guest.key = second[:]
	h, p := host(echoTCP(t))
	if _, _, err := guest.open(timeout(t), requestMessage(second[:], kindTCP, h, p)); err != errWebsite {
		t.Errorf("the second key on the same connection: %v", err)
	}
	first.mustEcho(t, "still here")
	c.mustOpen(t, target).mustEcho(t, "me too")
	// It is only the connection that does not suit the second key.
	server.connectAs(t, second[:]).mustOpen(t, requestMessage(second[:], kindTCP, h, p)).mustEcho(t, "hello")
}

func TestDescribedControl(t *testing.T) {
	server := serve(t, nil)
	c := server.connect(t)
	for name, message := range map[string][]byte{
		"TCP": server.target(kindTCP, echoTCP(t)),
		"UDP": server.target(kindUDP, echoUDP(t)),
	} {
		s := c.mustOpen(t, message)
		for _, content := range [][]byte{{controlNothing}, {controlNothing, 1, 2}, {3}, {255, 1, 2, 3}} {
			s.request.Write(appendFrame(nil, frameControl, content, 50))
			s.mustEcho(t, name)
		}
	}
}

// brokenBodies are ways to break a stream after a good start.
var brokenBodies = []struct {
	name string
	sent []byte
	end  error // nil means that the body does not end
}{
	{"unknown kind", []byte{0x80, 1, 0, 0, 'x'}, nil},
	{"last kind", []byte{0xc0, 1, 0, 0, 'x'}, nil},
	{"first reserved bit", []byte{0, 1, 0x80, 0, 'x'}, nil},
	{"second reserved bit", []byte{0, 1, 0x40, 0, 'x'}, nil},
	{"long content", appendFrame(nil, frameData, make([]byte, maxContent+1), 0), nil},
	{"broken by the sender", appendFrame(nil, frameControl, []byte{controlBroken, 11}, 0), nil},
	{"end inside a header", []byte{0, 1}, io.EOF},
	{"end inside the content", []byte{0, 5, 0, 0, 'x'}, io.EOF},
	{"end inside the padding", []byte{0, 1, 0, 5, 'x', 0}, io.EOF},
	{"reset", nil, errors.New("reset")},
}

func (s *plainStream) breakWith(sent []byte, end error) {
	s.request.Write(sent)
	if end != nil {
		s.request.CloseWithError(end)
	}
}

func TestDescribedBrokenStream(t *testing.T) {
	server := serve(t, nil)
	c := server.connect(t)
	tcp, udp := server.target(kindTCP, echoTCP(t)), server.target(kindUDP, echoUDP(t))
	for _, b := range brokenBodies {
		for network, target := range map[string][]byte{"TCP": tcp, "UDP": udp} {
			t.Run(b.name+" "+network, func(t *testing.T) {
				s := c.mustOpen(t, target)
				s.mustEcho(t, "hello")
				s.breakWith(b.sent, b.end)
				if _, err := s.readAll(); err != errBroken {
					t.Errorf("the client sees %v", err)
				}
			})
		}
	}
	c.mustOpen(t, tcp).mustEcho(t, "other streams live on")
}

// The target must not take a part of the data for all of it.
func TestDescribedBreakReachesTarget(t *testing.T) {
	l := listen(t)
	ends := make(chan error, 1)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			conn.Write([]byte("hello"))
			_, err = io.Copy(io.Discard, conn)
			conn.Close()
			ends <- err
		}
	}()
	server := serve(t, nil)
	c := server.connect(t)
	for _, b := range brokenBodies {
		t.Run(b.name, func(t *testing.T) {
			s := c.mustOpen(t, server.target(kindTCP, l.Addr().String()))
			s.send([]byte("the first half"))
			if _, err := s.read(5); err != nil {
				t.Fatal(err)
			}
			s.breakWith(b.sent, b.end)
			select {
			case err := <-ends:
				if err == nil {
					t.Error("the target sees a clean end")
				}
			case <-time.After(5 * time.Second):
				t.Error("the target sees nothing")
			}
		})
	}
}

// The end of the response ends the stream, whatever the client still wants to send.
func TestDescribedTargetEndsFirst(t *testing.T) {
	l := listen(t)
	ended := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.Write([]byte("bye"))
		conn.(*net.TCPConn).CloseWrite()
		_, err = io.Copy(io.Discard, conn)
		ended <- err
	}()
	server := serve(t, nil)
	s := server.connect(t).mustOpen(t, server.target(kindTCP, l.Addr().String()))
	if got, err := s.readAll(); err != nil || string(got) != "bye" {
		t.Fatalf("got %q, %v", got, err)
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("the connection to the target is still open")
	}
}

func TestDescribedBrokenTarget(t *testing.T) {
	l := listen(t)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		conn.Write([]byte("hello"))
		io.ReadFull(conn, make([]byte, 1))
		conn.(*net.TCPConn).SetLinger(0)
		conn.Close()
	}()
	server := serve(t, nil)
	s := server.connect(t).mustOpen(t, server.target(kindTCP, l.Addr().String()))
	if got, err := s.read(5); err != nil || string(got) != "hello" {
		t.Fatalf("got %q, %v", got, err)
	}
	s.send([]byte("x"))
	if _, err := s.next(); err != errBroken {
		t.Errorf("the client sees %v after a reset of the target", err)
	}
}

// Exact bytes from testdata/protocol.json

type hexBytes []byte

func (h *hexBytes) UnmarshalText(text []byte) (err error) {
	*h, err = hex.DecodeString(string(text))
	return err
}

type vectors struct {
	Key struct {
		Bytes, ID hexBytes
		Text      string
	}
	Binding  hexBytes
	Requests []struct {
		Name          string
		Version, Kind byte
		Port          uint16
		Host          *string
		Options       []struct {
			Number byte
			Value  hexBytes
		}
		Message, Signature hexBytes
		Cookie             string
		Code               byte
	}
	Answers []struct {
		Name, Request, Cookie string
		Newest, Oldest, Code  byte
		Details               hexBytes
		Valid                 bool
	}
	Frames []struct {
		Name, Result  string
		Bytes         hexBytes
		Zeros         int
		Content       *hexBytes
		ContentLength int `json:"content_length"`
		Padding       int
		Code          int
	}
	Links []struct {
		Name, Text                    string
		Valid                         bool
		Key, SNI, Pin, Browser, Title string
		Addresses, H3                 []string
	}
}

func readVectors(t *testing.T) (v vectors) {
	t.Helper()
	text, err := os.ReadFile("testdata/protocol.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(text, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVectorsRequests(t *testing.T) {
	v := readVectors(t)
	tcp, udp := echoTCP(t), echoUDP(t)
	dialed := make(chan string, 1)
	server := serve(t, func(config *placebo.ServerConfig) {
		config.Access = []placebo.Access{{Name: "test", Key: placebo.Key(v.Key.Bytes)}}
		config.Dial = func(ctx context.Context, _, network, address string) (net.Conn, error) {
			dialed <- network + " " + address
			return new(net.Dialer).DialContext(ctx, network, map[string]string{"tcp": tcp, "udp": udp}[network])
		}
	})
	c := server.connectAs(t, v.Key.Bytes)
	if id := requestStart(2, v.Key.Bytes)[1:]; !bytes.Equal(id, v.Key.ID) {
		t.Errorf("key id %x", id)
	}
	for _, r := range v.Requests {
		if r.Host != nil {
			var options []option
			for _, o := range r.Options {
				options = append(options, option{o.Number, o.Value})
			}
			if m := requestMessage(v.Key.Bytes, r.Kind, *r.Host, r.Port, options...); !bytes.Equal(m, r.Message) {
				t.Errorf("%s: message %x", r.Name, m)
			}
		}
		if cookie, signature := sealRequest(v.Key.Bytes, v.Binding, r.Message); cookie != r.Cookie || !bytes.Equal(signature, r.Signature) {
			t.Errorf("%s: cookie %s", r.Name, cookie)
		}
		// A server has another binding every time, so it gets the same message with another signature.
		_, answer, err := c.open(timeout(t), r.Message)
		if err != nil || answer.code != r.Code {
			t.Errorf("%s: got %+v, %v instead of code %d", r.Name, answer, err, r.Code)
			continue
		}
		if r.Code == 0 && r.Kind < kindCheck {
			network := map[byte]string{kindTCP: "tcp", kindUDP: "udp"}[r.Kind]
			want := network + " " + net.JoinHostPort(*r.Host, strconv.Itoa(int(r.Port)))
			if got := <-dialed; got != want {
				t.Errorf("%s: connected to %s instead of %s", r.Name, got, want)
			}
		}
	}
}

func TestVectorsAnswers(t *testing.T) {
	v := readVectors(t)
	signatures := map[string]hexBytes{}
	for _, r := range v.Requests {
		signatures[r.Name] = r.Signature
	}
	for _, a := range v.Answers {
		got, err := openAnswer(v.Key.Bytes, v.Binding, signatures[a.Request], a.Cookie)
		if !a.Valid {
			if err == nil {
				t.Errorf("%s: accepted", a.Name)
			}
			continue
		}
		if err != nil || got.newest != a.Newest || got.oldest != a.Oldest || got.code != a.Code || !bytes.Equal(got.details, a.Details) {
			t.Errorf("%s: got %+v, %v", a.Name, got, err)
		}
	}
}

func TestVectorsFrames(t *testing.T) {
	v := readVectors(t)
	server := serve(t, nil)
	c := server.connect(t)
	target := server.target(kindTCP, echoTCP(t))
	for _, f := range v.Frames {
		sent := append(slices.Clone(f.Bytes), make([]byte, f.Zeros)...)
		var want []byte
		if f.Content != nil {
			want = *f.Content
		} else {
			want = make([]byte, f.ContentLength)
		}

		// First the reader above. What follows a frame shows whether its end was found.
		r := &frameReader{body: bytes.NewReader(appendFrame(slices.Clone(sent), frameData, []byte("next"), 0))}
		got, err := r.next()
		switch f.Result {
		case "data":
			if err != nil || !bytes.Equal(got, want) || r.seen[0].padding != f.Padding {
				t.Errorf("%s: got %d bytes, %v", f.Name, len(got), err)
			}
			got, err = r.next()
			fallthrough
		case "skip":
			if err != nil || string(got) != "next" {
				t.Errorf("%s: then got %q, %v", f.Name, got, err)
			}
		default:
			if err != errBroken || r.code != f.Code {
				t.Errorf("%s: got %q, %v, code %d", f.Name, got, err, r.code)
			}
		}

		// Then the server.
		s := c.mustOpen(t, target)
		s.request.Write(sent)
		s.send([]byte("next"))
		s.closeWrite()
		got, err = s.readAll()
		switch f.Result {
		case "data", "skip":
			if want = append(want, "next"...); err != nil || !bytes.Equal(got, want) {
				t.Errorf("%s: the server has sent back %d bytes, %v", f.Name, len(got), err)
			}
		default:
			if err != errBroken {
				t.Errorf("%s: the server goes on: %q, %v", f.Name, got, err)
			}
		}
	}
}

func TestVectorsLinks(t *testing.T) {
	for _, l := range readVectors(t).Links {
		got, err := placebo.ParseLink(l.Text)
		if !l.Valid {
			if err == nil {
				t.Errorf("%s: accepted", l.Name)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", l.Name, err)
			continue
		}
		pin, _ := base64.RawURLEncoding.DecodeString(l.Pin)
		if len(pin) == 0 {
			pin = make([]byte, 32)
		}
		if got.Key.Encode() != l.Key || !slices.Equal(got.Addresses, l.Addresses) || !slices.Equal(got.QUIC, l.H3) || got.Name != l.SNI ||
			!bytes.Equal(got.Pin[:], pin) || got.Browser != l.Browser || got.Title != l.Title {
			t.Errorf("%s: got %q %q %x %q %q", l.Name, got.Addresses, got.Name, got.Pin[:], got.Browser, got.Title)
		}
	}
}

func TestDescribedGoingOn(t *testing.T) {
	server := serve(t, nil)
	first, second := server.connect(t), server.connect(t)
	name := option{2, bytes.Repeat([]byte{9}, 16)}
	h, p := host(echoTCP(t))
	old := first.mustOpen(t, requestMessage(server.key, kindTCP, h, p, name))
	old.mustEcho(t, "before")

	old.mayMove = true
	fresh := second.mustOpen(t, requestMessage(server.key, kindGoOn, "", 0, name))
	// Until this side is ready, it goes on in the old stream.
	if err := old.send([]byte("between")); err != nil {
		t.Fatal(err)
	}
	old.request.Write(appendFrame(nil, frameControl, []byte{controlMoved}, 20))
	old.closeWrite()
	if err := fresh.send([]byte(" and after")); err != nil {
		t.Fatal(err)
	}
	var got []byte
	in, moved := old.frameReader, false
	for len(got) < len("between and after") {
		content, err := in.next()
		if err == io.EOF && !moved && in.moved {
			in, moved = fresh.frameReader, true
			continue
		}
		if err != nil {
			t.Fatalf("%q, then %v", got, err)
		}
		got = append(got, content...)
	}
	if string(got) != "between and after" || !moved {
		t.Errorf("%q, moved %v", got, moved)
	}
	fresh.closeWrite()
	if rest, err := fresh.readAll(); err != nil || len(rest) > 0 {
		t.Errorf("%q, %v at the end", rest, err)
	}

	for what, message := range map[string][]byte{
		"a stream that has moved": requestMessage(server.key, kindGoOn, "", 0, name),
		"an unknown name":         requestMessage(server.key, kindGoOn, "", 0, option{2, bytes.Repeat([]byte{8}, 16)}),
	} {
		if _, answer, err := second.open(timeout(t), message); err != nil || answer.code == 0 {
			t.Errorf("%s: %+v, %v", what, answer, err)
		}
	}
	for what, message := range map[string][]byte{
		"no name":      requestMessage(server.key, kindGoOn, "", 0),
		"a short name": requestMessage(server.key, kindGoOn, "", 0, option{2, []byte{1}}),
		"a host":       requestMessage(server.key, kindGoOn, "a.test", 1, name),
		"more to say":  requestMessage(server.key, kindGoOn, "", 0, name, option{3, []byte{1}}),
	} {
		if _, answer, err := second.open(timeout(t), message); err != nil || answer.code != 4 {
			t.Errorf("%s: %+v, %v", what, answer, err)
		}
	}
}
