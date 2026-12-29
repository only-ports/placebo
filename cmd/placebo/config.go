package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/only-ports/placebo"
)

// serverConfig is the file of a server. It holds secrets.
type serverConfig struct {
	Listen    []string `json:"listen"`
	Addresses []string `json:"addresses"` // for links: how clients reach the server, best first

	// HTTP3 opens the same ports for UDP too. Calls and pages are faster there where
	// packets are lost. Clients manage without it if a network does not let it through.
	HTTP3 bool `json:"http3,omitempty"`

	// Domain leads to this server and gets a certificate from Let's Encrypt, for which
	// port 443 has to be open. Without it the certificate is self-signed.
	Domain string `json:"domain,omitempty"`
	Name   string `json:"name"` // in TLS, for links without a domain

	CertificateKey []byte `json:"certificate_key"` // of the self-signed one, PKCS #8
	Site           string `json:"site,omitempty"`  // a directory with what strangers see

	Access []access `json:"access"`
}

type access struct {
	Name  string      `json:"name"`
	Key   placebo.Key `json:"key"`
	Until *time.Time  `json:"until,omitempty"`
}

func newServerConfig(addresses []string, domain, name string) (serverConfig, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return serverConfig{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	return serverConfig{Addresses: addresses, Domain: domain, Name: name, CertificateKey: der}, err
}

func readServerConfig(path string) (serverConfig, error) {
	var c serverConfig
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields() // a misspelled name must not go unnoticed
	if err := d.Decode(&c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return c, fmt.Errorf("%s: something follows the end", path)
	}
	if len(c.Listen) == 0 {
		return c, fmt.Errorf("%s: no address to listen on", path)
	}
	if _, err := c.signer(); err != nil {
		return c, fmt.Errorf("%s: certificate_key: %w", path, err)
	}
	return c, nil
}

// write replaces the file at once, so that a running server never sees a half of it.
func (c serverConfig) write(path string) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*") // only for the owner
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(data, '\n'))
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (c serverConfig) signer() (crypto.Signer, error) {
	key, err := x509.ParsePKCS8PrivateKey(c.CertificateKey)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("not a key for certificates")
	}
	return signer, nil
}

func (c serverConfig) accessList() []placebo.Access {
	var list []placebo.Access
	for _, a := range c.Access {
		p := placebo.Access{Name: a.Name, Key: a.Key}
		if a.Until != nil {
			p.Until = *a.Until
		}
		list = append(list, p)
	}
	return list
}

func (c serverConfig) find(name string) int {
	return slices.IndexFunc(c.Access, func(a access) bool { return a.Name == name })
}

func (c serverConfig) link(a access) (placebo.Link, error) {
	l := placebo.Link{Title: a.Name, Addresses: c.Addresses, Name: c.Domain, Key: a.Key}
	if len(l.Addresses) == 0 {
		return l, errors.New("the config has no addresses for links")
	}
	if c.HTTP3 {
		l.QUIC = c.Addresses
	}
	if c.Domain == "" {
		signer, err := c.signer()
		if err != nil {
			return l, err
		}
		l.Name = c.Name
		if l.Pin, err = placebo.PinOfKey(signer); err != nil {
			return l, err
		}
	}
	return l, nil
}

// withPorts adds ports to an address that has none.
func withPorts(address string, ports []string) []string {
	if _, _, err := net.SplitHostPort(address); err == nil {
		return []string{address}
	}
	var out []string
	for _, p := range ports {
		out = append(out, net.JoinHostPort(address, p))
	}
	return out
}
