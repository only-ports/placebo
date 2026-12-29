package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/only-ports/placebo"
)

const defaultServerFile = "server.json"

func configOption(c *command) *string {
	return c.String("config", defaultServerFile, "file of the server")
}

func runInit(_ context.Context, args []string, out io.Writer) error {
	c := newCommand("init", "--address HOST [options]", out)
	path := configOption(c)
	address := c.String("address", "", "how clients reach the server: an IP address or a name")
	domain := c.String("domain", "", "a domain that leads to the server, for a certificate from Let's Encrypt")
	name := c.String("name", "www.example.org", "without a domain: the name of the site that an observer sees")
	ports := c.String("ports", "443,8443", "ports to listen on; when one is blocked, clients go on to the next")
	http3 := c.Bool("http3", true, "listen for HTTP/3 on the same ports of UDP: faster where packets are lost")
	rest, err := c.parse(args)
	if err != nil {
		return err
	}
	if *address == "" {
		*address = *domain
	}
	if err := c.want(rest, 0); err != nil || *address == "" {
		c.Usage()
		return errUsage
	}
	if _, err := os.Stat(*path); err == nil {
		return fmt.Errorf("%s is here already, it holds the keys of a server", *path)
	}
	list := strings.Split(*ports, ",")
	cfg, err := newServerConfig(withPorts(*address, list), *domain, *name)
	if err != nil {
		return err
	}
	for _, p := range list {
		cfg.Listen = append(cfg.Listen, ":"+p)
	}
	cfg.HTTP3 = *http3
	a := access{Name: "first", Key: placebo.NewKey()}
	cfg.Access = []access{a}
	l, err := cfg.link(a)
	if err != nil {
		return err
	}
	if _, err := placebo.ParseLink(l.String()); err != nil {
		return err
	}
	if err := cfg.write(*path); err != nil {
		return err
	}
	fmt.Fprintf(out, "%s is ready. Start the server with: placebo server\n\nThe link for the client, it is a secret:\n%s\n", *path, l)
	return nil
}

func runAccess(_ context.Context, args []string, out io.Writer) error {
	c := newCommand("access", "list | add NAME | link NAME | remove NAME", out)
	path := configOption(c)
	until := c.String("until", "", "for add: the last day of the access, like 2027-12-31")
	rest, err := c.parse(args)
	if err != nil {
		return err
	}
	if len(rest) == 0 {
		return c.want(rest, 1)
	}
	cfg, err := readServerConfig(*path)
	if err != nil {
		return err
	}
	if rest[0] == "list" {
		if err := c.want(rest, 1); err != nil {
			return err
		}
		w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		for _, a := range cfg.Access {
			end := "no end"
			if a.Until != nil {
				end = "until " + a.Until.Local().Format("2006-01-02 15:04")
			}
			fmt.Fprintf(w, "%s\t%s\n", a.Name, end)
		}
		return w.Flush()
	}
	if err := c.want(rest, 2); err != nil {
		return err
	}
	name := rest[1]
	place := cfg.find(name)
	if rest[0] != "add" && place < 0 {
		return fmt.Errorf("there is no access %q", name)
	}
	switch rest[0] {
	case "add":
		if place >= 0 {
			return fmt.Errorf("there is an access %q already", name)
		}
		a := access{Name: name, Key: placebo.NewKey()}
		if *until != "" {
			day, err := time.ParseInLocation("2006-01-02", *until, time.Local)
			if err != nil {
				return errors.New("--until takes a day like 2027-12-31")
			}
			end := day.AddDate(0, 0, 1)
			a.Until = &end
		}
		l, err := cfg.link(a)
		if err != nil {
			return err
		}
		cfg.Access = append(cfg.Access, a)
		if err := cfg.write(*path); err != nil {
			return err
		}
		fmt.Fprintln(out, l)
	case "link":
		l, err := cfg.link(cfg.Access[place])
		if err != nil {
			return err
		}
		fmt.Fprintln(out, l)
	case "remove":
		cfg.Access = slices.Delete(cfg.Access, place, place+1)
		return cfg.write(*path)
	default:
		c.Usage()
		return errUsage
	}
	return nil
}

var errPrivate = &placebo.Error{Reason: placebo.ReasonForbidden}

// allowed decides where clients may go. Tests replace it.
var allowed = publicOnly

// publicOnly runs after name resolution, so a name can not point inside either. The
// public address of the server itself is allowed: its owner may need SSH there.
func publicOnly(_, addr string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return err
	}
	ip := ap.Addr().Unmap()
	shared := netip.MustParsePrefix("100.64.0.0/10") // behind the NAT of a provider
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || shared.Contains(ip) {
		return errPrivate
	}
	return nil
}

// certificates gives the one from Let's Encrypt for the domain and a self-signed one
// for any other name, so that links made before there was a domain go on working.
func (c serverConfig) certificates(dir string, problem func(error)) (*tls.Config, error) {
	signer, err := c.signer()
	if err != nil {
		return nil, err
	}
	own := placebo.SelfSigned(signer, c.Name)
	if c.Domain == "" {
		return &tls.Config{GetCertificate: own}, nil
	}
	m := &autocert.Manager{Prompt: autocert.AcceptTOS, Cache: autocert.DirCache(dir), HostPolicy: autocert.HostWhitelist(c.Domain)}
	t := m.TLSConfig()
	t.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if !strings.EqualFold(hello.ServerName, c.Domain) {
			return own(hello)
		}
		cert, err := m.GetCertificate(hello)
		if err != nil {
			problem(err)
		}
		return cert, err
	}
	return t, nil
}

func runServer(ctx context.Context, args []string, out io.Writer) error {
	c := newCommand("server", "[options]", out)
	path := configOption(c)
	verbose := c.Bool("verbose", false, "print who connects, with addresses")
	if rest, err := c.parse(args); err != nil {
		return err
	} else if err := c.want(rest, 0); err != nil {
		return err
	}
	cfg, err := readServerConfig(*path)
	if err != nil {
		return err
	}
	dir := os.Getenv("STATE_DIRECTORY") // set by systemd
	if dir == "" {
		dir = filepath.Join(filepath.Dir(*path), "certificates")
	}
	certs, err := cfg.certificates(dir, func(err error) { say(out, "no certificate for %s: %v", cfg.Domain, err) })
	if err != nil {
		return err
	}
	dialer := net.Dialer{Control: allowed}
	server := placebo.ServerConfig{TLS: certs, Access: cfg.accessList(),
		Dial: func(ctx context.Context, _, network, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		}}
	if cfg.Site != "" {
		server.Site = http.FileServer(http.Dir(cfg.Site))
	}
	if *verbose {
		server.Event = func(e placebo.Event) {
			switch e.Kind {
			case placebo.ClientJoined:
				say(out, "%s connected from %s", e.Access, e.Address)
			case placebo.ClientLeft:
				say(out, "%s left %s, received %d KB, sent %d KB", e.Access, e.Address, e.In>>10, e.Out>>10)
			}
		}
	}
	s, err := placebo.NewServer(server)
	if err != nil {
		return err
	}
	defer s.Close()
	errs := make(chan error, 2*len(cfg.Listen))
	for i, a := range cfg.Listen {
		ln, err := placebo.ListenTCP(ctx, a)
		if err != nil {
			return err
		}
		say(out, "listening on %s", ln.Addr())
		if i == 0 && !sendsWithBBR(ln) {
			say(out, "BBR is off, so downloads on long routes may be slow. The page docs/server.md tells how to turn it on")
		}
		go func() { errs <- s.Serve(ln) }()
		if cfg.HTTP3 {
			_, port, _ := net.SplitHostPort(ln.Addr().String())
			host, _, _ := net.SplitHostPort(a)
			packets, err := net.ListenPacket("udp", net.JoinHostPort(host, port))
			if err != nil {
				return err
			}
			go func() { errs <- s.ServeQUIC(packets) }()
		}
	}
	go followAccess(ctx, *path, s, out)
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
		return nil
	}
}

const lookEvery = 500 * time.Millisecond

// followAccess applies changes of the access list in the file while the server runs.
// Other changes need a restart.
func followAccess(ctx context.Context, path string, s *placebo.Server, out io.Writer) {
	seen := stamp(path)
	tick := time.NewTicker(lookEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := stamp(path)
		if now == seen {
			continue
		}
		seen = now
		cfg, err := readServerConfig(path)
		if err == nil {
			err = s.SetAccess(cfg.accessList())
		}
		if err != nil {
			say(out, "the access list stays as it was: %v", err)
			continue
		}
		say(out, "the access list has changed, %d in it now", len(cfg.Access))
	}
}

type fileStamp struct {
	changed time.Time
	size    int64
}

func stamp(path string) fileStamp {
	info, err := os.Stat(path)
	if err != nil {
		return fileStamp{}
	}
	return fileStamp{info.ModTime(), info.Size()}
}
