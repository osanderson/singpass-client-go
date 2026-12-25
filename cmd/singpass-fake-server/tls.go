package main

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/osanderson/singpass-client-go/keyfile"
)

// The files -tls-ca-dir holds: the CA certificate apps trust, and its key.
const (
	caCertFile = "ca.pem"
	caKeyFile  = "ca-key.pem"
)

// tlsSettings are the -tls-* flags: a CA directory, or a certificate and key.
type tlsSettings struct {
	caDir, certFile, keyFile string
}

func (t tlsSettings) on() bool { return t.caDir != "" || t.certFile != "" || t.keyFile != "" }

func (t tlsSettings) check() error {
	switch {
	case t.caDir != "" && (t.certFile != "" || t.keyFile != ""):
		return errors.New("-tls-ca-dir and -tls-cert / -tls-key are alternatives: set one")
	case (t.certFile == "") != (t.keyFile == ""):
		return errors.New("-tls-cert and -tls-key go together")
	}
	return nil
}

// caLifetime is how long a new test CA lasts. It is short because people
// trust the CA in browsers and systems and forget it.
const caLifetime = 365 * 24 * time.Hour

// serverConfig returns the servers' TLS configuration. With a CA directory,
// it loads the CA there — creating it on first use, so apps that trust it
// keep working across restarts — and issues a certificate for hosts. It also
// returns that CA, or nil with -tls-cert and -tls-key.
func (t tlsSettings) serverConfig(hosts []string) (*tls.Config, *x509.Certificate, error) {
	if t.caDir == "" {
		cert, err := tls.LoadX509KeyPair(t.certFile, t.keyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("-tls-cert / -tls-key: %w", err)
		}
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil, nil
	}
	ca, caKey, err := loadOrCreateCA(t.caDir, hosts)
	if err != nil {
		return nil, nil, err
	}
	cert, err := issueServerCert(ca, caKey, hosts)
	if err != nil {
		return nil, nil, err
	}
	if err := checkCACovers(ca, cert, t.caDir); err != nil {
		return nil, nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, ca, nil
}

// replaceCA is how to replace the CA in dir, for an error message.
func replaceCA(dir string) string {
	return fmt.Sprintf("remove %s and %s from %s to make a new CA, then trust the new %s", caCertFile, caKeyFile, dir, caCertFile)
}

// restricted reports whether ca can only issue certificates for the names it
// lists. A CA made before the fake server restricted them can issue one for
// any name.
func restricted(ca *x509.Certificate) bool {
	return len(ca.PermittedDNSDomains) > 0 && len(ca.PermittedIPRanges) > 0
}

// checkCACovers checks that clients trusting ca, kept in dir, will accept
// cert, which it issued: that ca hasn't expired, and that a restricted CA
// allows every host name in cert. A CA made for other -singpass-url and
// -corppass-url host names doesn't.
func checkCACovers(ca *x509.Certificate, cert tls.Certificate, dir string) error {
	now := time.Now()
	if now.After(ca.NotAfter) {
		return fmt.Errorf("the test CA in %s expired on %s: %s", dir, ca.NotAfter.Format(time.DateOnly), replaceCA(dir))
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return fmt.Errorf("the test CA in %s can't issue a certificate for these host names (%w): %s", dir, err, replaceCA(dir))
	}
	return nil
}

// rootCAs returns the certificates a health check trusts: the CA, or the
// certificates in -tls-cert.
func (t tlsSettings) rootCAs() (*x509.CertPool, error) {
	path := t.certFile
	if t.caDir != "" {
		path = filepath.Join(t.caDir, caCertFile)
	}
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("%s holds no certificate", path)
	}
	return pool, nil
}

// loadOrCreateCA returns the CA in dir, creating its key and certificate if
// they don't exist yet. A new CA can only issue TLS server certificates, and
// only for hosts, so its key is no use for impersonating any other site to
// someone who trusts the CA.
func loadOrCreateCA(dir string, hosts []string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, nil, fmt.Errorf("-tls-ca-dir: %w", err)
	}
	key, _, err := keyfile.LoadOrGenerate(filepath.Join(dir, caKeyFile))
	if err != nil {
		return nil, nil, fmt.Errorf("-tls-ca-dir: %w", err)
	}
	certPath := filepath.Join(dir, caCertFile)
	if pemBytes, err := os.ReadFile(certPath); err == nil {
		block, _ := pem.Decode(pemBytes)
		if block == nil {
			return nil, nil, fmt.Errorf("%s: not a PEM certificate", certPath)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", certPath, err)
		}
		if !key.PublicKey.Equal(cert.PublicKey) {
			return nil, nil, fmt.Errorf("%s doesn't match %s: remove both to make a new CA", certPath, caKeyFile)
		}
		return cert, key, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "singpass-fake-server test CA (not GovTech, Singpass or Corppass)"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(caLifetime),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},

		PermittedDNSDomainsCritical: true,
	}
	for _, h := range hosts {
		switch ip := net.ParseIP(h); {
		case ip == nil:
			tmpl.PermittedDNSDomains = append(tmpl.PermittedDNSDomains, h)
		case ip.To4() != nil:
			tmpl.PermittedIPRanges = append(tmpl.PermittedIPRanges, &net.IPNet{IP: ip.To4(), Mask: net.CIDRMask(32, 32)})
		default:
			tmpl.PermittedIPRanges = append(tmpl.PermittedIPRanges, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
		}
	}
	// A name of a kind with no entry is unrestricted, so there must be both.
	if len(tmpl.PermittedDNSDomains) == 0 || len(tmpl.PermittedIPRanges) == 0 {
		return nil, nil, fmt.Errorf("a test CA needs a host name and an IP address to restrict itself to, got %q", hosts)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return nil, nil, fmt.Errorf("-tls-ca-dir: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

// issueServerCert issues a certificate for hosts, signed by the CA, with a
// fresh key. It lasts a year, or until the CA expires if that is sooner.
func issueServerCert(ca *x509.Certificate, caKey *ecdsa.PrivateKey, hosts []string) (tls.Certificate, error) {
	key, err := keyfile.GenerateECKey()
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	notAfter := now.AddDate(1, 0, 0)
	if ca.NotAfter.Before(notAfter) {
		notAfter = ca.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: hosts[0]},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.Raw}, PrivateKey: key}, nil
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n
}
