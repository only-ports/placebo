package main

import (
	"net"
	"os"
	"strings"
	"testing"

	"github.com/only-ports/placebo"
)

func TestSendsWithBBR(t *testing.T) {
	const dir = "/proc/sys/net/ipv4/"
	usual, _ := os.ReadFile(dir + "tcp_congestion_control")
	allowed, _ := os.ReadFile(dir + "tcp_allowed_congestion_control")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if got := sendsWithBBR(ln); got != strings.HasPrefix(string(usual), "bbr") {
		t.Errorf("the default is %q, but the answer is %v", usual, got)
	}
	if !strings.Contains(string(allowed), "bbr") {
		t.Skip("no BBR here")
	}
	ln, err = placebo.ListenTCP(t.Context(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if !sendsWithBBR(ln) {
		t.Error("BBR is allowed, but the server does not use it")
	}
}
