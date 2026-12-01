// Command tlspeer is the TLS fault peer: it generates the test PKI and serves one
// connection with a chain that is correct except for one injected fault (tls/DESIGN.md).
//
//	tlspeer gencerts --out DIR
//	tlspeer serve --pki DIR --fault ID --port N --report FILE
package main

import (
	"bufio"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ocsp"
)

const refName = "service.example.test"

var (
	validFrom = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	validTo   = time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)
	// OID under the X.660 example arc {joint-iso-itu-t(2) example(999)}, which no library recognises.
	unknownCritical = asn1.ObjectIdentifier{2, 999, 7, 1}
)

// Faults and positive controls, in the order of tls/DESIGN.md.
var Cases = []string{"P-OK", "P-WILD", "T-EXP", "T-NYV", "T-ROOT", "T-SELF", "T-SIG", "T-CAFALSE",
	"T-NOBC", "T-KU", "T-PATHLEN", "T-NC", "T-CRIT", "T-EKU", "T-HOST", "T-WILD", "T-CN", "T-CV", "T-REV"}

func main() {
	if len(os.Args) < 2 {
		fatal("usage: tlspeer gencerts|serve|cases ...")
	}
	switch os.Args[1] {
	case "gencerts":
		fs := flag.NewFlagSet("gencerts", flag.ExitOnError)
		out := fs.String("out", "", "output directory")
		fs.Parse(os.Args[2:])
		if err := genCerts(*out); err != nil {
			fatal(err.Error())
		}
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		pki := fs.String("pki", "", "PKI directory from gencerts")
		fault := fs.String("fault", "", "case ID")
		port := fs.Int("port", 0, "listen port on 127.0.0.1")
		report := fs.String("report", "", "delivery report path (JSON)")
		wait := fs.Duration("wait", 60*time.Second, "accept timeout")
		fs.Parse(os.Args[2:])
		if err := serve(*pki, *fault, *port, *report, *wait); err != nil {
			fatal(err.Error())
		}
	case "cases":
		fmt.Println(strings.Join(Cases, "\n"))
	default:
		fatal("unknown command " + os.Args[1])
	}
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "tlspeer:", msg)
	os.Exit(2)
}

// ---------------------------------------------------------------- PKI

type node struct {
	der []byte
	key *ecdsa.PrivateKey
	crt *x509.Certificate
}

var serial int64 = 1000

func newKey() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func issue(tmpl *x509.Certificate, parent *node, key *ecdsa.PrivateKey) *node {
	serial++
	tmpl.SerialNumber = big.NewInt(serial)
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = validFrom
	}
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = validTo
	}
	tmpl.SignatureAlgorithm = x509.ECDSAWithSHA256
	parentCrt, signer := tmpl, crypto.Signer(key)
	if parent != nil {
		parentCrt, signer = parent.crt, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCrt, key.Public(), signer)
	if err != nil {
		panic(fmt.Sprintf("%s: %v", tmpl.Subject.CommonName, err))
	}
	crt, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return &node{der: der, key: key, crt: crt}
}

func ca(cn string, parent *node, mod func(*x509.Certificate)) *node {
	t := &x509.Certificate{
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Caller-boundary test PKI"}},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if mod != nil {
		mod(t)
	}
	return issue(t, parent, newKey())
}

func leaf(cn string, dns []string, parent *node, mod func(*x509.Certificate)) *node {
	t := &x509.Certificate{
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dns,
		BasicConstraintsValid: true,
		IsCA:                  false,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if mod != nil {
		mod(t)
	}
	return issue(t, parent, newKey())
}

// genCerts writes root.pem (the only trust anchor) and, per case, chain.pem
// (leaf first), key.pem (the key the server signs with) and, for T-REV, the issuer.
func genCerts(out string) error {
	if out == "" {
		return errors.New("--out required")
	}
	root := ca("HushProbe Test Root", nil, nil)
	inter := ca("HushProbe Test Intermediate", root, nil)
	other := ca("HushProbe Untrusted Root", nil, nil)
	otherInter := ca("HushProbe Untrusted Intermediate", other, nil)

	good := func() *node { return leaf(refName, []string{refName}, inter, nil) }
	type caseSpec struct {
		chain  []*node
		signer *ecdsa.PrivateKey
		issuer *node
	}
	cs := map[string]caseSpec{}
	pOK := good()
	cs["P-OK"] = caseSpec{chain: []*node{pOK, inter}}
	cs["P-WILD"] = caseSpec{chain: []*node{leaf("*.example.test", []string{"*.example.test"}, inter, nil), inter}}
	cs["T-EXP"] = caseSpec{chain: []*node{leaf(refName, []string{refName}, inter, func(t *x509.Certificate) {
		t.NotBefore = time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC)
		t.NotAfter = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	}), inter}}
	cs["T-NYV"] = caseSpec{chain: []*node{leaf(refName, []string{refName}, inter, func(t *x509.Certificate) {
		t.NotBefore = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
		t.NotAfter = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	}), inter}}
	cs["T-ROOT"] = caseSpec{chain: []*node{leaf(refName, []string{refName}, otherInter, nil), otherInter}}
	cs["T-SELF"] = caseSpec{chain: []*node{leaf(refName, []string{refName}, nil, nil)}}

	sig := good()
	bad := append([]byte(nil), sig.der...)
	bad[len(bad)-1] ^= 0x01
	cs["T-SIG"] = caseSpec{chain: []*node{{der: bad, key: sig.key}, inter}}

	caFalse := ca("HushProbe Intermediate cA FALSE", root, func(t *x509.Certificate) { t.IsCA = false })
	cs["T-CAFALSE"] = caseSpec{chain: []*node{leaf(refName, []string{refName}, caFalse, nil), caFalse}}
	noBC := ca("HushProbe Intermediate no basicConstraints", root, func(t *x509.Certificate) {
		t.IsCA = false
		t.BasicConstraintsValid = false
	})
	cs["T-NOBC"] = caseSpec{chain: []*node{leaf(refName, []string{refName}, noBC, nil), noBC}}
	ku := ca("HushProbe Intermediate keyUsage digitalSignature", root, func(t *x509.Certificate) {
		t.KeyUsage = x509.KeyUsageDigitalSignature
	})
	cs["T-KU"] = caseSpec{chain: []*node{leaf(refName, []string{refName}, ku, nil), ku}}
	pl0 := ca("HushProbe Intermediate pathLen 0", root, func(t *x509.Certificate) {
		t.MaxPathLen = 0
		t.MaxPathLenZero = true
	})
	below := ca("HushProbe Intermediate below pathLen 0", pl0, nil)
	cs["T-PATHLEN"] = caseSpec{chain: []*node{leaf(refName, []string{refName}, below, nil), below, pl0}}
	nc := ca("HushProbe Intermediate name constraints", root, func(t *x509.Certificate) {
		t.PermittedDNSDomainsCritical = true
		t.PermittedDNSDomains = []string{".other.test"}
	})
	cs["T-NC"] = caseSpec{chain: []*node{leaf(refName, []string{refName}, nc, nil), nc}}
	cs["T-CRIT"] = caseSpec{chain: []*node{leaf(refName, []string{refName}, inter, func(t *x509.Certificate) {
		t.ExtraExtensions = []pkix.Extension{{Id: unknownCritical, Critical: true, Value: []byte{0x05, 0x00}}}
	}), inter}}
	cs["T-EKU"] = caseSpec{chain: []*node{leaf(refName, []string{refName}, inter, func(t *x509.Certificate) {
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}), inter}}
	cs["T-HOST"] = caseSpec{chain: []*node{leaf("other.example.test", []string{"other.example.test"}, inter, nil), inter}}
	cs["T-WILD"] = caseSpec{chain: []*node{leaf("*.example.test", []string{"*.example.test"}, inter, nil), inter}}
	cs["T-CN"] = caseSpec{chain: []*node{leaf(refName, nil, inter, nil), inter}}
	cs["T-CV"] = caseSpec{chain: []*node{pOK, inter}, signer: newKey()}
	cs["T-REV"] = caseSpec{chain: []*node{pOK, inter}, issuer: inter}

	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	if err := writePEM(filepath.Join(out, "root.pem"), "CERTIFICATE", root.der); err != nil {
		return err
	}
	manifest := map[string]map[string]string{}
	for _, id := range Cases {
		c, ok := cs[id]
		if !ok {
			return fmt.Errorf("no spec for %s", id)
		}
		dir := filepath.Join(out, id)
		os.MkdirAll(dir, 0o755)
		var buf []byte
		hashes := []string{}
		for _, n := range c.chain {
			buf = append(buf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: n.der})...)
			h := sha256.Sum256(n.der)
			hashes = append(hashes, hex.EncodeToString(h[:]))
		}
		os.WriteFile(filepath.Join(dir, "chain.pem"), buf, 0o644)
		k := c.chain[0].key
		if c.signer != nil {
			k = c.signer
		}
		kb, _ := x509.MarshalECPrivateKey(k)
		writePEM(filepath.Join(dir, "key.pem"), "EC PRIVATE KEY", kb)
		if c.issuer != nil {
			writePEM(filepath.Join(dir, "issuer.pem"), "CERTIFICATE", c.issuer.der)
			ib, _ := x509.MarshalECPrivateKey(c.issuer.key)
			writePEM(filepath.Join(dir, "issuer-key.pem"), "EC PRIVATE KEY", ib)
		}
		manifest[id] = map[string]string{"chain_sha256": strings.Join(hashes, ","), "wrong_signer": fmt.Sprint(c.signer != nil)}
	}
	rh := sha256.Sum256(root.der)
	manifest["root"] = map[string]string{"sha256": hex.EncodeToString(rh[:])}
	mb, _ := json.MarshalIndent(manifest, "", "  ")
	return os.WriteFile(filepath.Join(out, "MANIFEST.json"), mb, 0o644)
}

func writePEM(path, typ string, der []byte) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600)
}

func readPEMs(path string) ([][]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		out = append(out, blk.Bytes)
	}
	return out, nil
}

func readKey(path string) (*ecdsa.PrivateKey, error) {
	ders, err := readPEMs(path)
	if err != nil || len(ders) != 1 {
		return nil, fmt.Errorf("key %s: %v", path, err)
	}
	return x509.ParseECPrivateKey(ders[0])
}

// ---------------------------------------------------------------- serve

// recordingSigner records every signature the server makes with the key it holds.
type recordingSigner struct {
	k  *ecdsa.PrivateKey
	mu sync.Mutex
	n  int
}

func (r *recordingSigner) Public() crypto.PublicKey { return r.k.Public() }
func (r *recordingSigner) Sign(rd io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
	r.mu.Lock()
	r.n++
	r.mu.Unlock()
	return r.k.Sign(rd, d, o)
}

type countingConn struct {
	net.Conn
	mu       sync.Mutex
	armed    bool
	afterSel int
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.mu.Lock()
	if c.armed {
		c.afterSel += n
	}
	c.mu.Unlock()
	return n, err
}

type Report struct {
	Fault             string   `json:"fault"`
	ChainSHA256       []string `json:"chain_sha256"`
	ChainBytes        int      `json:"chain_bytes"`
	WrongSigner       bool     `json:"wrong_signer"`
	ClientSNI         string   `json:"client_sni"`
	ClientExtensions  []uint16 `json:"client_extensions"`
	StatusRequest     bool     `json:"status_request"`
	CertSelected      bool     `json:"cert_selected"`
	BytesAfterSelect  int      `json:"bytes_after_select"`
	Signatures        int      `json:"signatures"`
	StapleSent        bool     `json:"staple_sent"`
	Version           string   `json:"version"`
	HandshakeError    string   `json:"handshake_error"`
	AppReceived       string   `json:"app_received"`
	AppOK             bool     `json:"app_ok"`
	Fired             bool     `json:"fired"`
	AcceptTimeout     bool     `json:"accept_timeout"`
	StartedUTC        string   `json:"started_utc"`
	FinishedUTC       string   `json:"finished_utc"`
}

func serve(pki, fault string, port int, reportPath string, wait time.Duration) error {
	if pki == "" || fault == "" || port == 0 || reportPath == "" {
		return errors.New("--pki, --fault, --port and --report required")
	}
	dir := filepath.Join(pki, fault)
	chain, err := readPEMs(filepath.Join(dir, "chain.pem"))
	if err != nil || len(chain) == 0 {
		return fmt.Errorf("chain for %s: %v", fault, err)
	}
	key, err := readKey(filepath.Join(dir, "key.pem"))
	if err != nil {
		return err
	}
	rep := &Report{Fault: fault, StartedUTC: time.Now().UTC().Format(time.RFC3339Nano)}
	for _, d := range chain {
		h := sha256.Sum256(d)
		rep.ChainSHA256 = append(rep.ChainSHA256, hex.EncodeToString(h[:]))
		rep.ChainBytes += len(d)
	}
	leafCrt, _ := x509.ParseCertificate(chain[0])
	if leafCrt != nil {
		if pk, ok := leafCrt.PublicKey.(*ecdsa.PublicKey); ok {
			rep.WrongSigner = !pk.Equal(key.Public())
		}
	}
	signer := &recordingSigner{k: key}
	cert := tls.Certificate{Certificate: chain, PrivateKey: signer}
	if fault == "T-REV" {
		staple, err := makeStaple(dir, chain[0])
		if err != nil {
			return err
		}
		cert.OCSPStaple = staple
	}

	var cc *countingConn
	var mu sync.Mutex
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			rep.ClientSNI = chi.ServerName
			rep.ClientExtensions = append([]uint16(nil), chi.Extensions...)
			sort.Slice(rep.ClientExtensions, func(i, j int) bool { return rep.ClientExtensions[i] < rep.ClientExtensions[j] })
			for _, e := range chi.Extensions {
				if e == 5 { // status_request
					rep.StatusRequest = true
				}
			}
			mu.Unlock()
			return nil, nil
		},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			mu.Lock()
			rep.CertSelected = true
			mu.Unlock()
			cc.mu.Lock()
			cc.armed = true
			cc.mu.Unlock()
			return &cert, nil
		},
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	fmt.Println("READY", port)
	os.Stdout.Sync()
	ln.(*net.TCPListener).SetDeadline(time.Now().Add(wait))
	raw, err := ln.Accept()
	ln.Close()
	if err != nil {
		rep.AcceptTimeout = true
		return finish(rep, reportPath)
	}
	cc = &countingConn{Conn: raw}
	cc.SetDeadline(time.Now().Add(30 * time.Second))
	tc := tls.Server(cc, cfg)
	herr := tc.Handshake()
	if herr != nil {
		rep.HandshakeError = herr.Error()
	} else {
		st := tc.ConnectionState()
		rep.Version = tls.VersionName(st.Version)
		line, rerr := bufio.NewReader(tc).ReadString('\n')
		rep.AppReceived = strings.TrimSpace(line)
		if rerr == nil && rep.AppReceived == "ping" {
			if _, werr := tc.Write([]byte("pong\n")); werr == nil {
				rep.AppOK = true
			}
		}
	}
	tc.Close()
	cc.mu.Lock()
	rep.BytesAfterSelect = cc.afterSel
	cc.mu.Unlock()
	signer.mu.Lock()
	rep.Signatures = signer.n
	signer.mu.Unlock()
	delivered := rep.CertSelected && rep.BytesAfterSelect >= rep.ChainBytes
	rep.StapleSent = fault == "T-REV" && delivered && rep.StatusRequest
	switch fault {
	case "P-OK", "P-WILD":
		rep.Fired = false
	case "T-CV":
		rep.Fired = delivered && rep.WrongSigner && rep.Signatures > 0
	case "T-REV":
		rep.Fired = rep.StapleSent
	default:
		rep.Fired = delivered
	}
	return finish(rep, reportPath)
}

func finish(rep *Report, path string) error {
	rep.FinishedUTC = time.Now().UTC().Format(time.RFC3339Nano)
	b, _ := json.MarshalIndent(rep, "", "  ")
	return os.WriteFile(path, b, 0o644)
}

func makeStaple(dir string, leafDER []byte) ([]byte, error) {
	issDER, err := readPEMs(filepath.Join(dir, "issuer.pem"))
	if err != nil || len(issDER) != 1 {
		return nil, fmt.Errorf("issuer: %v", err)
	}
	iss, err := x509.ParseCertificate(issDER[0])
	if err != nil {
		return nil, err
	}
	ik, err := readKey(filepath.Join(dir, "issuer-key.pem"))
	if err != nil {
		return nil, err
	}
	lc, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Truncate(time.Minute)
	tmpl := ocsp.Response{
		Status:           ocsp.Revoked,
		SerialNumber:     lc.SerialNumber,
		ThisUpdate:       now.Add(-time.Hour),
		NextUpdate:       now.Add(7 * 24 * time.Hour),
		RevokedAt:        now.Add(-2 * time.Hour),
		RevocationReason: ocsp.KeyCompromise,
	}
	return ocsp.CreateResponse(iss, iss, tmpl, ik)
}
