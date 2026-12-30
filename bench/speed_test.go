// Package bench compares the speed of tunnels, see speed.sh.
package bench

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"github.com/only-ports/placebo"
)

// Only the port of the tunnel goes through the slow line, the sites are next to the
// server. Their addresses exist only inside the container.
const (
	site       = "203.0.113.10:443"
	cover      = "203.0.113.11:443"
	coverName  = "site.test"
	tunnelPort = "8443"
	socks      = "127.0.0.1:1080"
)

func TestSpeed(t *testing.T) {
	loss := os.Getenv("LOSS")
	if loss == "" {
		t.Skip("only by speed.sh")
	}
	startSites(t)
	name := os.Getenv("TUNNEL")
	var both []*exec.Cmd
	switch name {
	case "placebo":
		both = startPlacebo(t)
	case "reality":
		both = startReality(t)
	default:
		t.Fatalf("no tunnel %q", name)
	}
	size := 60 << 20
	if loss == "none" {
		size = 2 << 30
	}
	line := measure(t, size)
	fmt.Printf("loss %-5s %-8s %s, server %s, client %s\n", loss, name, line, usage(t, both[0]), usage(t, both[1]))
}

// measure times a browser that works through the proxy.
func measure(t *testing.T, size int) string {
	d, err := proxy.SOCKS5("tcp", socks, nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	browser := func() *http.Client {
		return &http.Client{Timeout: time.Minute, Transport: &http.Transport{
			DialContext: d.(proxy.ContextDialer).DialContext, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	}
	get := func(h *http.Client, n int) time.Duration {
		start := time.Now()
		r, err := h.Get(fmt.Sprintf("https://%s/?n=%d", site, n))
		if err != nil {
			t.Error(err)
			return 0
		}
		defer r.Body.Close()
		if got, err := io.Copy(io.Discard, r.Body); got != int64(n) {
			t.Errorf("%d bytes of %d, %v", got, n, err)
		}
		return time.Since(start)
	}
	median := func(count int, one func() time.Duration) int64 {
		var all []time.Duration
		for range count {
			all = append(all, one())
		}
		slices.Sort(all)
		return all[len(all)/2].Milliseconds()
	}
	first := get(browser(), 100).Milliseconds()
	next := median(20, func() time.Duration { return get(browser(), 100) })
	page := median(7, func() time.Duration { // 40 pictures over 8 connections
		start := time.Now()
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				h := browser()
				for range 5 {
					get(h, 20<<10)
				}
			})
		}
		wg.Wait()
		return time.Since(start)
	})
	took := get(browser(), size)
	return fmt.Sprintf("first site %4d ms, next %4d ms, page %4d ms, download %5.0f Mbit/s", first, next, page,
		float64(size)*8/took.Seconds()/1e6)
}

// usage reads the peak of memory and the processor time of a process.
func usage(t *testing.T, c *exec.Cmd) string {
	dir := fmt.Sprintf("/proc/%d/", c.Process.Pid)
	status, err := os.ReadFile(dir + "status")
	if err != nil {
		t.Fatal(err)
	}
	var peak int
	if _, after, ok := strings.Cut(string(status), "VmHWM:"); ok {
		_, _ = fmt.Sscan(after, &peak)
	}
	stat, err := os.ReadFile(dir + "stat")
	if err != nil {
		t.Fatal(err)
	}
	_, after, _ := strings.Cut(string(stat), ") ")
	fields := strings.Fields(after)
	user, _ := strconv.Atoi(fields[11])
	system, _ := strconv.Atoi(fields[12])
	return fmt.Sprintf("%2d MB %4.1f s", peak>>10, float64(user+system)/100)
}

// startSites serves as many bytes as the question asks for.
func startSites(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{site, cover} {
		s := &http.Server{Addr: addr, ErrorLog: log.New(io.Discard, "", 0),
			TLSConfig: &tls.Config{GetCertificate: placebo.SelfSigned(key, coverName), MinVersion: tls.VersionTLS13},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n, _ := strconv.Atoi(r.URL.Query().Get("n"))
				w.Header().Set("Content-Length", strconv.Itoa(n))
				_, _ = io.CopyN(w, zeros{}, int64(n))
			})}
		go func() { t.Error(s.ListenAndServeTLS("", "")) }()
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { return len(p), nil }

// program is a binary next to the test.
func program(name string, args ...string) *exec.Cmd {
	c := exec.Command(filepath.Join(filepath.Dir(os.Args[0]), name), args...)
	c.Stderr = os.Stderr
	return c
}

func start(t *testing.T, c *exec.Cmd) *exec.Cmd {
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	time.Sleep(time.Second)
	return c
}

func startPlacebo(t *testing.T) []*exec.Cmd {
	config := filepath.Join(t.TempDir(), "server.json")
	out, err := program("placebo", "init", "--address", "127.0.0.1", "--ports", tunnelPort, "--config", config).Output()
	if err != nil {
		t.Fatal(err)
	}
	link := string(out[strings.Index(string(out), "placebo://"):])
	return []*exec.Cmd{
		start(t, program("placebo", "server", "--config", config)),
		start(t, program("placebo", "client", strings.TrimSpace(link), "--socks", socks)),
	}
}

type obj = map[string]any

func startReality(t *testing.T) []*exec.Cmd {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	const user = "5f0c9a52-8b53-4a0e-9d5e-0a2f6f3f1f10" // lives only as long as the test
	bbr := obj{"tcpCongestion": "bbr"}
	server := startXray(t, "server", obj{
		"inbounds": []obj{{"listen": "127.0.0.1", "port": tunnelPort, "protocol": "vless",
			"settings": obj{"clients": []obj{{"id": user, "flow": "xtls-rprx-vision"}}, "decryption": "none"},
			"streamSettings": obj{"network": "raw", "security": "reality", "sockopt": bbr, "realitySettings": obj{
				"dest": cover, "serverNames": []string{coverName}, "privateKey": b64(key.Bytes()), "shortIds": []string{"ab"}}}}},
		"outbounds": []obj{{"protocol": "freedom", "settings": obj{"firewall": []obj{{"action": "allow"}}}}}}) // the site has a private address
	time.Sleep(4 * time.Second) // it studies the cover site first
	port, _ := strconv.Atoi(tunnelPort)
	client := startXray(t, "client", obj{
		"inbounds": []obj{{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}},
		"outbounds": []obj{{"protocol": "vless", "settings": obj{"address": "127.0.0.1", "port": port,
			"id": user, "encryption": "none", "flow": "xtls-rprx-vision"},
			"streamSettings": obj{"network": "raw", "security": "reality", "sockopt": bbr, "realitySettings": obj{
				"serverName": coverName, "fingerprint": "chrome", "publicKey": b64(key.PublicKey().Bytes()), "shortId": "ab"}}}}})
	return []*exec.Cmd{server, client}
}

func startXray(t *testing.T, name string, c obj) *exec.Cmd {
	c["log"] = obj{"loglevel": "error", "access": "none"}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name+".json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return start(t, program("xray", "run", "-c", path))
}
