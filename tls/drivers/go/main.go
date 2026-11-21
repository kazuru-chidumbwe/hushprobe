// Go crypto/tls client driver. Arms: default (ServerName, RootCAs), skipverify (InsecureSkipVerify).
// Go exposes no verification result after a completed handshake, so no field is counted.
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"
)

func main() {
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: driver ARM PORT NAME CAFILE")
		os.Exit(2)
	}
	arm, port, name, cafile := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	if arm != "default" && arm != "skipverify" {
		fmt.Fprintln(os.Stderr, "bad arm")
		os.Exit(2)
	}
	pem, err := os.ReadFile(cafile)
	if err != nil {
		os.Exit(2)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	cfg := &tls.Config{ServerName: name, RootCAs: pool, InsecureSkipVerify: arm == "skipverify"}
	out := map[string]any{"arm": arm, "lib_version": runtime.Version(), "returned_error": false, "error": "",
		"handshake_done": false, "status_signal": false, "status": map[string]any{}, "app_ok": false, "version": ""}
	d := &net.Dialer{Timeout: 30 * time.Second}
	c, err := tls.DialWithDialer(d, "tcp", "127.0.0.1:"+port, cfg)
	if err != nil {
		out["returned_error"] = true
		out["error"] = err.Error()
	} else {
		st := c.ConnectionState()
		out["handshake_done"] = true
		out["version"] = tls.VersionName(st.Version)
		out["raw"] = map[string]any{"verified_chains": len(st.VerifiedChains), "ocsp_response_bytes": len(st.OCSPResponse)}
		c.SetDeadline(time.Now().Add(30 * time.Second))
		if _, err := c.Write([]byte("ping\n")); err == nil {
			line, _ := bufio.NewReader(c).ReadString('\n')
			out["app_ok"] = strings.TrimSpace(line) == "pong"
		}
		c.Close()
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
}
