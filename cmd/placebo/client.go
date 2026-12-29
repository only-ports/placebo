package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/only-ports/placebo"
)

const openTimeout = 30 * time.Second

// clientOptions are common for the commands that connect to a server.
type clientOptions struct {
	iface, browser *string
	http3          *bool
}

func newClientOptions(c *command) clientOptions {
	return clientOptions{
		c.String("interface", "", "network interface to connect through, past another VPN"),
		c.String("browser", "", "browser to look like, instead of the one in the link: auto, chrome or firefox"),
		c.Bool("http3", true, "try HTTP/3 if the link offers it"),
	}
}

func (o clientOptions) client(c *command, args []string, event func(placebo.Event)) (*placebo.Client, error) {
	if link := os.Getenv("PLACEBO_LINK"); link != "" && len(args) == 0 {
		args = []string{link}
	}
	if err := c.want(args, 1); err != nil {
		return nil, err
	}
	link, err := placebo.ParseLink(args[0])
	if err != nil {
		return nil, err
	}
	cfg := placebo.ClientFrom(link)
	cfg.Event = event
	if !*o.http3 {
		cfg.QUIC = nil
	}
	if *o.browser != "" {
		cfg.Browser = *o.browser
	}
	if *o.iface != "" {
		control, err := bindTo(*o.iface)
		if err != nil {
			return nil, err
		}
		cfg.Dial = (&net.Dialer{Control: control}).DialContext
	}
	return placebo.NewClient(cfg)
}

func runCheck(ctx context.Context, args []string, out io.Writer) error {
	c := newCommand("check", "LINK [options]", out)
	options := newClientOptions(c)
	args, err := c.parse(args)
	if err != nil {
		return err
	}
	client, err := options.client(c, args, func(e placebo.Event) {
		switch e.Kind {
		case placebo.Connected:
			fmt.Fprintf(out, "%s answers, connected in %d ms as %s\n", e.Address, e.Took.Milliseconds(), e.Browser)
		case placebo.ConnectFailed:
			fmt.Fprintf(out, "%s does not work: %v\n", e.Address, e.Err)
		}
	})
	if err != nil {
		return err
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(ctx, openTimeout)
	defer cancel()
	if err := client.Warm(ctx); err != nil {
		return err
	}
	const size = 100 << 10 // some networks let the first kilobytes through and nothing after them
	took, err := client.Check(ctx, size)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Works: %d KB came in %d ms\n", size>>10, took.Milliseconds())
	return nil
}

func runClient(ctx context.Context, args []string, out io.Writer) error {
	c := newCommand("client", "LINK [options]", out)
	options := newClientOptions(c)
	socks := c.String("socks", "127.0.0.1:1080", "where applications connect to, SOCKS5")
	early := c.String("early-ports", "443", "ports of TLS, where applications speak first: their first message goes with the request")
	args, err := c.parse(args)
	if err != nil {
		return err
	}
	client, err := options.client(c, args, func(e placebo.Event) { tell(out, e) })
	if err != nil {
		return err
	}
	defer client.Close()
	ln, err := listenLocal(*socks)
	if err != nil {
		return err
	}
	say(out, "SOCKS5 on %s", ln.Addr())
	proxy := &proxy{client: client, early: strings.Split(*early, ","), problem: func(err error) { say(out, "%s", explain(err)) }}
	go func() { // a wrong link should be noticed now and not in the browser
		ctx, cancel := context.WithTimeout(ctx, openTimeout)
		defer cancel()
		if _, err := client.Check(ctx, 0); err != nil && ctx.Err() == nil {
			proxy.report(err)
		}
	}()
	return proxy.serve(ctx, ln)
}

func tell(out io.Writer, e placebo.Event) {
	switch e.Kind {
	case placebo.Connected:
		say(out, "connected to %s in %d ms as %s", e.Address, e.Took.Milliseconds(), e.Browser)
	case placebo.ConnectFailed:
		say(out, "%s does not work: %v", e.Address, e.Err)
	case placebo.Disconnected:
		say(out, "%s closed the connection", e.Address)
	case placebo.Unresponsive:
		say(out, "the connection to %s did not survive, opening another one when needed", e.Address)
	case placebo.Frozen:
		say(out, "%s is frozen, leaving it (received %d KB, sent %d KB)", e.Address, e.In>>10, e.Out>>10)
	case placebo.Idle:
		say(out, "nobody uses the connection to %s, closing it", e.Address)
	case placebo.BrowserChanged:
		say(out, "from now on as %s", e.Browser)
	}
}

// listenLocal refuses other addresses: the proxy has no password.
func listenLocal(addr string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err != nil || !ip.IsLoopback() {
		return nil, errors.New("--socks takes only addresses like 127.0.0.1:1080, because the proxy has no password")
	}
	return net.Listen("tcp", addr)
}
