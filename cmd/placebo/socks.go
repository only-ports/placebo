package main

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/only-ports/placebo"
)

// SOCKS5, see RFC 1928.
const (
	socksVersion = 5

	socksConnect   = 1
	socksAssociate = 3

	socksIPv4 = 1
	socksName = 3
	socksIPv6 = 4

	socksOK          = 0
	socksFailure     = 1
	socksForbidden   = 2
	socksUnreachable = 4
	socksRefused     = 5
	socksNoCommand   = 7
	socksNoAddress   = 8
)

// proxy gives applications a SOCKS5 server.
type proxy struct {
	client  *placebo.Client
	early   []string // ports where applications speak first
	problem func(error)

	mu       sync.Mutex
	reported map[placebo.Reason]time.Time
}

// report tells about trouble with the server, but not again and again: an
// application may try hundreds of times.
func (p *proxy) report(err error) {
	reason := placebo.ReasonOf(err)
	switch reason {
	case "":
		return // the application has left
	case placebo.ReasonForbidden, placebo.ReasonUnreachable, placebo.ReasonRefused, placebo.ReasonNoName, placebo.ReasonTimeout:
		return // about a single address, the application learns it
	}
	p.mu.Lock()
	quiet := time.Since(p.reported[reason]) < time.Minute
	if !quiet {
		if p.reported == nil {
			p.reported = map[placebo.Reason]time.Time{}
		}
		p.reported[reason] = time.Now()
	}
	p.mu.Unlock()
	if !quiet {
		p.problem(err)
	}
}

func (p *proxy) serve(ctx context.Context, ln net.Listener) error {
	defer context.AfterFunc(ctx, func() { ln.Close() })()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go p.handle(ctx, c)
	}
}

var errAddress = errors.New("unknown kind of address")

// readAddress reads an address the way SOCKS5 writes it.
func readAddress(r io.Reader) (string, error) {
	var b [256]byte
	if _, err := io.ReadFull(r, b[:1]); err != nil {
		return "", err
	}
	var host string
	switch b[0] {
	case socksIPv4, socksIPv6:
		raw := b[:4]
		if b[0] == socksIPv6 {
			raw = b[:16]
		}
		if _, err := io.ReadFull(r, raw); err != nil {
			return "", err
		}
		ip, _ := netip.AddrFromSlice(raw)
		host = ip.Unmap().String()
	case socksName:
		if _, err := io.ReadFull(r, b[:1]); err != nil {
			return "", err
		}
		name := b[:b[0]]
		if _, err := io.ReadFull(r, name); err != nil {
			return "", err
		}
		host = string(name)
	default:
		return "", errAddress
	}
	if _, err := io.ReadFull(r, b[:2]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(b[:2])))), nil
}

// appendAddress writes an address the same way.
func appendAddress(b []byte, address string) []byte {
	host, port, _ := net.SplitHostPort(address)
	if ip, err := netip.ParseAddr(host); err != nil {
		b = append(b, socksName, byte(len(host)))
		b = append(b, host...)
	} else {
		kind := byte(socksIPv4)
		if ip.Is6() {
			kind = socksIPv6
		}
		b = append(append(b, kind), ip.AsSlice()...)
	}
	n, _ := strconv.Atoi(port)
	return binary.BigEndian.AppendUint16(b, uint16(n))
}

func reply(c net.Conn, code byte, address string) {
	_, _ = c.Write(appendAddress([]byte{socksVersion, code, 0}, address))
}

const nowhere = "0.0.0.0:0"

// readRequest returns what the application wants.
func readRequest(c net.Conn) (command byte, target string, err error) {
	var b [255]byte
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		return 0, "", err
	}
	if b[0] != socksVersion {
		return 0, "", errors.New("not SOCKS5")
	}
	methods := b[:b[1]]
	if _, err := io.ReadFull(c, methods); err != nil {
		return 0, "", err
	}
	if !slices.Contains(methods, 0) { // only without a password
		_, _ = c.Write([]byte{socksVersion, 0xff})
		return 0, "", errors.New("the application wants a password")
	}
	if _, err := c.Write([]byte{socksVersion, 0}); err != nil {
		return 0, "", err
	}
	if _, err := io.ReadFull(c, b[:3]); err != nil {
		return 0, "", err
	}
	command = b[1]
	target, err = readAddress(c)
	if errors.Is(err, errAddress) {
		reply(c, socksNoAddress, nowhere)
	}
	return command, target, err
}

func (p *proxy) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	command, target, err := readRequest(c)
	if err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	switch command {
	case socksConnect:
		p.connect(ctx, c, target)
	case socksAssociate:
		p.associate(ctx, c)
	default:
		reply(c, socksNoCommand, nowhere)
	}
}

func (p *proxy) connect(ctx context.Context, c net.Conn, target string) {
	// Saying yes before the server has answered lets a TLS handshake of the application go
	// out together with the request.
	if _, port, _ := net.SplitHostPort(target); slices.Contains(p.early, port) {
		reply(c, socksOK, nowhere)
		if err := p.client.Splice(ctx, c, "tcp", target); err != nil {
			p.report(err)
			abort(c)
		}
		return
	}
	octx, cancel := context.WithTimeout(ctx, openTimeout)
	remote, err := p.client.DialContext(octx, "tcp", target)
	cancel()
	if err != nil {
		p.report(err)
		reply(c, replyFor(err), nowhere)
		return
	}
	defer remote.Close()
	defer context.AfterFunc(ctx, func() { remote.Close() })()
	reply(c, socksOK, nowhere)
	go func() {
		if _, err := io.Copy(remote, c); err != nil {
			_ = remote.(interface{ SetLinger(int) error }).SetLinger(0)
			remote.Close()
			return
		}
		_ = remote.(interface{ CloseWrite() error }).CloseWrite()
	}()
	if _, err := io.Copy(c, remote); err != nil {
		abort(c)
	}
}

// abort makes the application see an error instead of a clean end.
func abort(c net.Conn) {
	if t, ok := c.(*net.TCPConn); ok {
		_ = t.SetLinger(0)
	}
}

func replyFor(err error) byte {
	switch placebo.ReasonOf(err) {
	case placebo.ReasonForbidden:
		return socksForbidden
	case placebo.ReasonUnreachable, placebo.ReasonNoName, placebo.ReasonTimeout:
		return socksUnreachable
	case placebo.ReasonRefused:
		return socksRefused
	}
	return socksFailure
}

const (
	maxFlows    = 128             // of one application
	refusedRest = 5 * time.Second // applications repeat packets, a refusal must not cost a request each time
)

// association carries datagrams of one application to many addresses.
type association struct {
	socket *net.UDPConn
	proxy  *proxy

	mu    sync.Mutex
	app   netip.AddrPort // where the application sends from
	flows map[string]*flow
}

// associate serves datagrams until the application closes the connection.
func (p *proxy) associate(ctx context.Context, c net.Conn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	here := c.LocalAddr().(*net.TCPAddr)
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: here.IP, Zone: here.Zone})
	if err != nil {
		reply(c, socksFailure, nowhere)
		return
	}
	defer socket.Close()
	a := &association{socket: socket, proxy: p, flows: map[string]*flow{}}
	go a.read(ctx)
	reply(c, socksOK, socket.LocalAddr().String())
	_, _ = io.Copy(io.Discard, c)
}

func (a *association) read(ctx context.Context) {
	buf := make([]byte, 64<<10)
	for {
		n, from, err := a.socket.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		a.mu.Lock()
		if !a.app.IsValid() {
			a.app = from
		}
		ours := a.app == from
		a.mu.Unlock()
		if n < 4 || !ours || buf[2] != 0 { // fragments are not supported
			continue
		}
		packet := &reader{buf[3:n]}
		target, err := readAddress(packet)
		if err != nil {
			continue
		}
		a.flow(ctx, target).put(slices.Clone(packet.rest))
	}
}

// reader is like bytes.Reader and shows what is left.
type reader struct{ rest []byte }

func (r *reader) Read(p []byte) (int, error) {
	if len(r.rest) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.rest)
	r.rest = r.rest[n:]
	return n, nil
}

// flow returns the flow to an address. If there are too many, a new one takes the
// place of the one that has been silent longest.
func (a *association) flow(ctx context.Context, target string) *flow {
	a.mu.Lock()
	defer a.mu.Unlock()
	if f, ok := a.flows[target]; ok {
		f.last = time.Now()
		return f
	}
	if len(a.flows) >= maxFlows {
		quiet := slices.MinFunc(slices.Collect(maps.Values(a.flows)), func(x, y *flow) int { return cmp.Compare(x.last.UnixNano(), y.last.UnixNano()) })
		quiet.cancel()
		delete(a.flows, quiet.target)
	}
	ctx, cancel := context.WithCancel(ctx)
	f := &flow{association: a, target: target, last: time.Now(), in: make(chan []byte, 256), ctx: ctx, cancel: cancel}
	a.flows[target] = f
	go f.serve()
	return f
}

// flow is a net.Conn for datagrams between the application and one address.
type flow struct {
	net.Conn    // only for the methods nobody calls
	association *association
	target      string
	last        time.Time // guarded by association.mu
	in          chan []byte
	ctx         context.Context
	cancel      context.CancelFunc
}

func (f *flow) serve() {
	defer f.cancel()
	err := f.association.proxy.client.Splice(f.ctx, f, "udp", f.target)
	if err != nil && f.ctx.Err() == nil {
		f.association.proxy.report(err)
		select {
		case <-f.ctx.Done():
		case <-time.After(refusedRest):
		}
	}
	a := f.association
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.flows[f.target] == f {
		delete(a.flows, f.target)
	}
}

func (f *flow) put(data []byte) {
	select {
	case f.in <- data:
	default: // it is late anyway
	}
}

func (f *flow) Read(p []byte) (int, error) {
	select {
	case data := <-f.in:
		return copy(p, data), nil
	case <-f.ctx.Done():
		return 0, io.EOF
	}
}

func (f *flow) Write(p []byte) (int, error) {
	a := f.association
	a.mu.Lock()
	f.last = time.Now()
	to := a.app
	a.mu.Unlock()
	if _, err := a.socket.WriteToUDPAddrPort(append(appendAddress([]byte{0, 0, 0}, f.target), p...), to); err != nil {
		return 0, err
	}
	return len(p), nil
}
