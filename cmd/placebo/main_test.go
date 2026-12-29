package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	xproxy "golang.org/x/net/proxy"

	"github.com/only-ports/placebo"
)

// screen is what a command prints, readable while it runs.
type screen struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *screen) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// wait returns the first group of a pattern once it shows up.
func (s *screen) wait(t *testing.T, pattern string) string {
	t.Helper()
	re := regexp.MustCompile(pattern)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if m := re.FindStringSubmatch(s.String()); m != nil {
			return m[len(m)-1]
		}
	}
	t.Fatalf("no %q in:\n%s", pattern, s)
	return ""
}

func must(t *testing.T, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	if err := run(t.Context(), args, &out); err != nil {
		t.Fatalf("%s: %v", args, err)
	}
	return out.String()
}

func start(t *testing.T, args ...string) *screen {
	t.Helper()
	s := &screen{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, args, s) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("%s: %v", args[0], err)
		}
	})
	return s
}

func freePort(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

// startServer returns the file of a running server and a link to it.
func startServer(t *testing.T) (path, link string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "server.json")
	out := must(t, "init", "--address", "127.0.0.1", "--ports", freePort(t), "--config", path)
	link = strings.TrimSpace(out[strings.Index(out, "placebo://"):])
	start(t, "server", "--config", path).wait(t, "listening on")
	return path, link
}

func reachLocal(t *testing.T) {
	allowed = func(string, string, syscall.RawConn) error { return nil }
	t.Cleanup(func() { allowed = publicOnly })
}

func echoTCP(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

func echoUDP(t *testing.T) string {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteTo(append([]byte("echo "), buf[:n]...), from)
		}
	}()
	return c.LocalAddr().String()
}

func TestProxyTCP(t *testing.T) {
	reachLocal(t)
	path, link := startServer(t)
	socks := start(t, "client", link, "--socks", "127.0.0.1:0").wait(t, `SOCKS5 on (\S+)`)
	d, _ := xproxy.SOCKS5("tcp", socks, nil, xproxy.Direct)
	c, err := d.Dial("tcp", echoTCP(t))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	data := bytes.Repeat([]byte("placebo"), 100<<10)
	go func() { _, _ = c.Write(data); _ = c.(interface{ CloseWrite() error }).CloseWrite() }()
	if got, err := io.ReadAll(c); err != nil || !bytes.Equal(got, data) {
		t.Errorf("%d bytes of %d, %v", len(got), len(data), err)
	}
	dead := net.JoinHostPort("127.0.0.1", freePort(t))
	if _, err := d.Dial("tcp", dead); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("a closed port: %v", err)
	}

	// Taking the access away in the file works on the running server.
	c, err = d.Dial("tcp", echoTCP(t))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	must(t, "access", "remove", "first", "--config", path)
	begin := time.Now()
	_ = c.SetReadDeadline(begin.Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || time.Since(begin) > time.Second {
		t.Errorf("the connection lived for %v: %v", time.Since(begin), err)
	}
}

func TestProxyUDP(t *testing.T) {
	reachLocal(t)
	_, link := startServer(t)
	socks := start(t, "client", link, "--socks", "127.0.0.1:0").wait(t, `SOCKS5 on (\S+)`)
	c, err := net.Dial("tcp", socks)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	var head [5]byte
	if _, err := io.ReadFull(c, head[:]); err != nil || head != [5]byte{5, 0, 5, 0, 0} {
		t.Fatal(head, err)
	}
	relay, err := readAddress(c)
	if err != nil {
		t.Fatal(err)
	}
	u, err := net.Dial("udp", relay)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	_ = u.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 100)
	for _, target := range []string{echoUDP(t), echoUDP(t)} {
		for _, text := range []string{"one", "two"} {
			_, _ = u.Write(append(appendAddress([]byte{0, 0, 0}, target), text...))
			n, err := u.Read(buf)
			if want := append(appendAddress([]byte{0, 0, 0}, target), "echo "+text...); err != nil || !bytes.Equal(buf[:n], want) {
				t.Fatalf("%q instead of %q, %v", buf[:n], want, err)
			}
		}
	}
	// Nobody else may use the way back.
	stranger, _ := net.Dial("udp", relay)
	defer stranger.Close()
	_, _ = stranger.Write(append(appendAddress([]byte{0, 0, 0}, echoUDP(t)), "x"...))
	_ = stranger.SetDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := stranger.Read(buf); err == nil {
		t.Errorf("a stranger got %q", buf[:n])
	}
}

func TestPrivateAddressesAreRefused(t *testing.T) {
	for _, a := range []string{"127.0.0.1:22", "[::1]:22", "10.0.0.1:80", "169.254.169.254:80", "100.64.0.1:80", "0.0.0.0:22", "[fd00::1]:80",
		"[::ffff:192.168.0.1]:80", "224.0.0.1:80"} {
		if err := publicOnly("tcp", a, nil); placebo.ReasonOf(err) != placebo.ReasonForbidden {
			t.Errorf("%s: %v", a, err)
		}
	}
	if err := publicOnly("tcp", "93.184.216.34:80", nil); err != nil {
		t.Error(err)
	}
	_, link := startServer(t)
	socks := start(t, "client", link, "--socks", "127.0.0.1:0").wait(t, `SOCKS5 on (\S+)`)
	d, _ := xproxy.SOCKS5("tcp", socks, nil, xproxy.Direct)
	for _, target := range []string{echoTCP(t), "localhost:22"} { // also by name
		if _, err := d.Dial("tcp", target); err == nil {
			t.Errorf("%s is reachable through the server", target)
		}
	}
}

func TestCheckCommand(t *testing.T) {
	path, link := startServer(t)
	if out := must(t, "check", link); !strings.Contains(out, "Works") {
		t.Error(out)
	}
	t.Setenv("PLACEBO_LINK", link)
	must(t, "check", "--browser", "firefox")
	must(t, "access", "remove", "first", "--config", path)
	time.Sleep(3 * lookEvery)
	err := run(t.Context(), []string{"check"}, io.Discard)
	if placebo.ReasonOf(err) != placebo.ReasonKey || !strings.Contains(explain(err), "does not know this key") {
		t.Errorf("%v", err)
	}
}

func TestAccessCommands(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.json")
	must(t, "init", "--address", "203.0.113.1", "--config", path)
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("others can read the keys: %v %v", info.Mode(), err)
	}
	if err := run(t.Context(), []string{"init", "--address", "203.0.113.1", "--config", path}, io.Discard); err == nil {
		t.Error("the keys of a server were overwritten")
	}
	added := must(t, "access", "add", "phone", "--until", "2099-12-31", "--config", path)
	link, err := placebo.ParseLink(added)
	if err != nil || link.Title != "phone" || len(link.Addresses) != 2 || link.Pin == (placebo.Pin{}) {
		t.Errorf("%+v %v", link, err)
	}
	if again := must(t, "access", "link", "phone", "--config", path); again != added {
		t.Error("the link has changed")
	}
	if list := must(t, "access", "list", "--config", path); !strings.Contains(list, "phone  until 2100-01-01 00:00") || !strings.Contains(list, "first  no end") {
		t.Error(list)
	}
	must(t, "access", "remove", "phone", "--config", path)
	for _, args := range [][]string{{"add", "first"}, {"link", "phone"}, {"remove", "phone"}, {"add", "x", "--until", "tomorrow"}, {"rename", "first"}, {}} {
		if err := run(t.Context(), append(append([]string{"access"}, args...), "--config", path), io.Discard); err == nil {
			t.Errorf("%s: no error", args)
		}
	}
	cfg, err := readServerConfig(path)
	if err != nil || len(cfg.Access) != 1 {
		t.Errorf("%d left, %v", len(cfg.Access), err)
	}
}

func TestDomainLinks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.json")
	must(t, "init", "--domain", "example.com", "--config", path)
	l, err := placebo.ParseLink(must(t, "access", "link", "first", "--config", path))
	if err != nil || l.Name != "example.com" || l.Addresses[0] != "example.com:443" || l.Pin != (placebo.Pin{}) {
		t.Errorf("%+v %v", l, err)
	}
}

func TestConfigMistakes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.json")
	must(t, "init", "--address", "203.0.113.1", "--config", path)
	good, _ := os.ReadFile(path)
	for name, bad := range map[string]string{
		"a misspelled name": strings.Replace(string(good), `"listen"`, `"lisen"`, 1),
		"a cut file":        string(good[:len(good)/2]),
		"two files":         string(good) + string(good),
		"nothing to do":     "{}",
	} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readServerConfig(path); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if !json.Valid(good) {
		t.Error("not JSON")
	}
}

func TestSocksOnlyLocal(t *testing.T) {
	for _, a := range []string{"0.0.0.0:0", ":0", "192.168.0.1:0", "localhost:0"} {
		if ln, err := listenLocal(a); err == nil {
			ln.Close()
			t.Errorf("%s: an open proxy", a)
		}
	}
}

func TestReasonsAreExplained(t *testing.T) {
	for _, r := range []placebo.Reason{placebo.ReasonVersion, placebo.ReasonEnded, placebo.ReasonUnsupported, placebo.ReasonMalformed,
		placebo.ReasonForbidden, placebo.ReasonUnreachable, placebo.ReasonRefused, placebo.ReasonNoName, placebo.ReasonTimeout,
		placebo.ReasonBusy, placebo.ReasonFailed, placebo.ReasonKey, placebo.ReasonCertificate, placebo.ReasonServer, placebo.ReasonBroken} {
		if explanations[r] == "" {
			t.Errorf("%s has no text", r)
		}
	}
	if got := explain(errors.New("plain")); got != "plain" {
		t.Error(got)
	}
}
