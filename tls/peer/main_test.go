package main

// Tests of the TLS fault peer: every case carries exactly the one fault tls/DESIGN.md names, and the
// delivery report says fired only when the Certificate message (and, for T-CV and T-REV, the wrong
// signature or the staple) reached the client.

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var pkiDir string

func TestMain(m *testing.M) {
	d, err := os.MkdirTemp("", "tlspeer-test")
	if err != nil {
		panic(err)
	}
	pkiDir = filepath.Join(d, "pki")
	if err := genCerts(pkiDir); err != nil {
		panic(err)
	}
	code := m.Run()
	os.RemoveAll(d)
	os.Exit(code)
}

func chainOf(t *testing.T, id string) []*x509.Certificate {
	t.Helper()
	ders, err := readPEMs(filepath.Join(pkiDir, id, "chain.pem"))
	if err != nil || len(ders) == 0 {
		t.Fatalf("%s: chain: %v", id, err)
	}
	var out []*x509.Certificate
	for _, d := range ders {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			t.Fatalf("%s: parse: %v", id, err)
		}
		out = append(out, c)
	}
	return out
}

func rootCert(t *testing.T) *x509.Certificate {
	t.Helper()
	ders, err := readPEMs(filepath.Join(pkiDir, "root.pem"))
	if err != nil || len(ders) != 1 {
		t.Fatalf("root: %v", err)
	}
	c, err := x509.ParseCertificate(ders[0])
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// verify runs Go's path validation as a client of the reference name would.
func verify(chain []*x509.Certificate, root *x509.Certificate, name string) error {
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: name,
		CurrentTime: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

func refFor(id string) string {
	switch id {
	case "T-WILD":
		return "a.service.example.test"
	case "P-WILD":
		return "wild.example.test"
	}
	return refName
}

func TestEveryCaseHasFiles(t *testing.T) {
	for _, id := range Cases {
		for _, f := range []string{"chain.pem", "key.pem"} {
			if _, err := os.Stat(filepath.Join(pkiDir, id, f)); err != nil {
				t.Errorf("%s: %s missing", id, f)
			}
		}
	}
	var m map[string]map[string]string
	b, err := os.ReadFile(filepath.Join(pkiDir, "MANIFEST.json"))
	if err != nil || json.Unmarshal(b, &m) != nil {
		t.Fatalf("manifest: %v", err)
	}
	if len(m) != len(Cases)+1 {
		t.Errorf("manifest has %d entries, want %d", len(m), len(Cases)+1)
	}
}

// Controls, and the two faults that are not in the chain, must pass path validation.
func TestValidChains(t *testing.T) {
	root := rootCert(t)
	for _, id := range []string{"P-OK", "P-WILD", "T-CV", "T-REV"} {
		if err := verify(chainOf(t, id), root, refFor(id)); err != nil {
			t.Errorf("%s: want a valid chain, got %v", id, err)
		}
	}
}

// Each chain fault breaks path validation or service identity (for T-KU, crypto/x509 refuses an issuer whose
// keyUsage lacks keyCertSign in CheckSignatureFrom).
func TestFaultsBreakValidation(t *testing.T) {
	root := rootCert(t)
	for _, id := range []string{"T-EXP", "T-NYV", "T-ROOT", "T-SELF", "T-SIG", "T-CAFALSE", "T-NOBC", "T-KU", "T-PATHLEN",
		"T-NC", "T-CRIT", "T-EKU", "T-HOST", "T-WILD", "T-CN"} {
		if err := verify(chainOf(t, id), root, refFor(id)); err == nil {
			t.Errorf("%s: chain validated, want a failure", id)
		}
	}
}

// The one property each fault changes, and nothing else that a control has.
func TestOneFaultEach(t *testing.T) {
	ok := chainOf(t, "P-OK")
	goodInter := ok[1].Raw
	leafFaults := map[string]func(l *x509.Certificate) bool{
		"T-EXP":  func(l *x509.Certificate) bool { return l.NotAfter.Year() == 2020 },
		"T-NYV":  func(l *x509.Certificate) bool { return l.NotBefore.Year() == 2099 },
		"T-CRIT": func(l *x509.Certificate) bool { return len(l.UnhandledCriticalExtensions) == 1 },
		"T-EKU": func(l *x509.Certificate) bool {
			return len(l.ExtKeyUsage) == 1 && l.ExtKeyUsage[0] == x509.ExtKeyUsageClientAuth
		},
		"T-HOST": func(l *x509.Certificate) bool { return len(l.DNSNames) == 1 && l.DNSNames[0] == "other.example.test" },
		"T-WILD": func(l *x509.Certificate) bool { return len(l.DNSNames) == 1 && l.DNSNames[0] == "*.example.test" },
		"T-CN":   func(l *x509.Certificate) bool { return len(l.DNSNames) == 0 && l.Subject.CommonName == refName },
	}
	for id, prop := range leafFaults {
		c := chainOf(t, id)
		if len(c) != 2 || !bytes.Equal(c[1].Raw, goodInter) {
			t.Errorf("%s: intermediate differs from P-OK's", id)
		}
		if err := c[0].CheckSignatureFrom(c[1]); err != nil {
			t.Errorf("%s: leaf not signed by the intermediate: %v", id, err)
		}
		if !prop(c[0]) {
			t.Errorf("%s: fault property not present", id)
		}
	}

	// T-SIG: the leaf's signature, and only its last byte, differs from a valid signature.
	sig := chainOf(t, "T-SIG")
	if !bytes.Equal(sig[1].Raw, goodInter) {
		t.Error("T-SIG: intermediate differs")
	}
	if err := sig[0].CheckSignatureFrom(sig[1]); err == nil {
		t.Error("T-SIG: leaf signature verifies")
	}

	// Intermediate faults: the leaf is a good leaf for the reference name, signed by the faulty intermediate.
	interFaults := map[string]func(i *x509.Certificate) bool{
		"T-CAFALSE": func(i *x509.Certificate) bool { return i.BasicConstraintsValid && !i.IsCA },
		"T-NOBC": func(i *x509.Certificate) bool {
			return !i.BasicConstraintsValid && i.KeyUsage&x509.KeyUsageCertSign != 0 && i.Version == 3
		},
		"T-KU": func(i *x509.Certificate) bool {
			return i.IsCA && i.KeyUsage == x509.KeyUsageDigitalSignature
		},
		"T-NC": func(i *x509.Certificate) bool {
			return i.IsCA && len(i.PermittedDNSDomains) == 1 && i.PermittedDNSDomains[0] == ".other.test"
		},
	}
	root := rootCert(t)
	for id, prop := range interFaults {
		c := chainOf(t, id)
		if len(c) != 2 {
			t.Fatalf("%s: chain length %d", id, len(c))
		}
		if !prop(c[1]) {
			t.Errorf("%s: fault property not present in the intermediate", id)
		}
		if err := c[1].CheckSignatureFrom(root); err != nil {
			t.Errorf("%s: intermediate not signed by the root: %v", id, err)
		}
		// signature only: CheckSignatureFrom would also apply the CA checks the fault breaks
		if err := c[1].CheckSignature(c[0].SignatureAlgorithm, c[0].RawTBSCertificate, c[0].Signature); err != nil {
			t.Errorf("%s: leaf not signed by the intermediate: %v", id, err)
		}
		if c[0].DNSNames[0] != refName || c[0].ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
			t.Errorf("%s: leaf is not a good leaf", id)
		}
	}
	pl := chainOf(t, "T-PATHLEN")
	if len(pl) != 3 || !(pl[2].MaxPathLenZero && pl[2].MaxPathLen == 0) || !pl[1].IsCA {
		t.Error("T-PATHLEN: want leaf, intermediate below pathLen 0, intermediate with pathLen 0")
	}

	// Trust faults.
	rt := chainOf(t, "T-ROOT")
	if err := rt[1].CheckSignatureFrom(root); err == nil {
		t.Error("T-ROOT: intermediate chains to the trusted root")
	}
	self := chainOf(t, "T-SELF")
	if len(self) != 1 || !bytes.Equal(self[0].RawIssuer, self[0].RawSubject) || self[0].CheckSignature(self[0].SignatureAlgorithm, self[0].RawTBSCertificate, self[0].Signature) != nil {
		t.Error("T-SELF: want one self-signed certificate")
	}
}

// T-CV signs with a key that does not match the leaf; every other case signs with the leaf's key.
func TestSigningKeys(t *testing.T) {
	for _, id := range Cases {
		k, err := readKey(filepath.Join(pkiDir, id, "key.pem"))
		if err != nil {
			t.Fatal(err)
		}
		leafKey := chainOf(t, id)[0].PublicKey
		match := fmt.Sprint(leafKey) == fmt.Sprint(k.Public())
		if id == "T-CV" && match {
			t.Error("T-CV: key matches the leaf")
		}
		if id != "T-CV" && !match {
			t.Errorf("%s: key does not match the leaf", id)
		}
	}
}

// ---------------------------------------------------------------- delivery

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// handshake serves one case and connects a crypto/tls client; it returns the delivery report and the
// client's handshake error.
func handshake(t *testing.T, id string, cfg *tls.Config) (Report, error) {
	t.Helper()
	port := freePort(t)
	rp := filepath.Join(t.TempDir(), "report.json")
	done := make(chan error, 1)
	stdout := os.Stdout
	devnull, _ := os.Open(os.DevNull)
	os.Stdout = devnull
	go func() { done <- serve(pkiDir, id, port, rp, 10*time.Second) }()
	var conn net.Conn
	var err error
	for i := 0; i < 100; i++ {
		conn, err = net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	os.Stdout = stdout
	if err != nil {
		t.Fatalf("%s: dial: %v", id, err)
	}
	c := tls.Client(conn, cfg)
	herr := c.Handshake()
	if herr == nil {
		c.Write([]byte("ping\n"))
		buf := make([]byte, 16)
		c.Read(buf)
	}
	c.Close()
	if err := <-done; err != nil {
		t.Fatalf("%s: serve: %v", id, err)
	}
	var r Report
	b, err := os.ReadFile(rp)
	if err != nil || json.Unmarshal(b, &r) != nil {
		t.Fatalf("%s: report: %v", id, err)
	}
	return r, herr
}

func clientCfg(t *testing.T, name string) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(rootCert(t))
	return &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12}
}

func TestDeliveryControl(t *testing.T) {
	r, err := handshake(t, "P-OK", clientCfg(t, refName))
	if err != nil {
		t.Fatalf("P-OK: handshake: %v", err)
	}
	if r.Fired || !r.AppOK || !r.CertSelected || r.BytesAfterSelect < r.ChainBytes {
		t.Errorf("P-OK: report %+v", r)
	}
}

// A verifying client aborts after the Certificate message; the fault still counts as delivered.
func TestDeliveryRejected(t *testing.T) {
	r, err := handshake(t, "T-EXP", clientCfg(t, refName))
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("T-EXP: want an expiry error, got %v", err)
	}
	if !r.Fired || r.AppOK {
		t.Errorf("T-EXP: report %+v", r)
	}
}

func TestDeliveryWrongSigner(t *testing.T) {
	cfg := clientCfg(t, refName)
	cfg.MinVersion = tls.VersionTLS13
	r, err := handshake(t, "T-CV", cfg)
	if err == nil {
		t.Error("T-CV: handshake succeeded")
	}
	if !r.Fired || !r.WrongSigner || r.Signatures == 0 {
		t.Errorf("T-CV: report %+v", r)
	}
}

// crypto/tls clients send status_request, so the revoked staple is delivered.
func TestDeliveryStaple(t *testing.T) {
	r, err := handshake(t, "T-REV", clientCfg(t, refName))
	if err != nil {
		t.Fatalf("T-REV: handshake: %v", err)
	}
	if !r.StatusRequest || !r.StapleSent || !r.Fired {
		t.Errorf("T-REV: report %+v", r)
	}
}

// No client connects: the report says so and nothing fired.
func TestAcceptTimeout(t *testing.T) {
	rp := filepath.Join(t.TempDir(), "report.json")
	stdout := os.Stdout
	devnull, _ := os.Open(os.DevNull)
	os.Stdout = devnull
	err := serve(pkiDir, "T-EXP", freePort(t), rp, 200*time.Millisecond)
	os.Stdout = stdout
	if err != nil {
		t.Fatal(err)
	}
	var r Report
	b, _ := os.ReadFile(rp)
	json.Unmarshal(b, &r)
	if !r.AcceptTimeout || r.Fired {
		t.Errorf("timeout: report %+v", r)
	}
}
