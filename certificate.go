package placebo

import (
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"sync"
	"time"
)

// SelfSigned makes certificates for a server without a domain. They are renewed all
// the time, but the pin of the key stays, see PinOfKey. For tls.Config.GetCertificate.
//
// The censor on the way does not see a certificate in TLS 1.3, but whoever visits
// the server does, and a self-signed one looks unusual there.
func SelfSigned(key crypto.Signer, name string) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	var mu sync.Mutex
	var current *tls.Certificate
	const life, renew = 90 * 24 * time.Hour, 30 * 24 * time.Hour
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		now := time.Now()
		if current != nil && current.Leaf.NotAfter.Sub(now) > renew && now.After(current.Leaf.NotBefore) {
			return current, nil
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
		if err != nil {
			return nil, err
		}
		tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
			NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(life),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
		if err != nil {
			return nil, err
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		current = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
		return current, nil
	}
}

// PinOfKey returns the pin that certificates of this key have.
func PinOfKey(key crypto.Signer) (Pin, error) {
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return Pin{}, err
	}
	return PinOf(&x509.Certificate{RawSubjectPublicKeyInfo: der}), nil
}
