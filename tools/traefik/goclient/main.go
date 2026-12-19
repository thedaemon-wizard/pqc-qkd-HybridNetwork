// Makes one HTTPS GET to each URL it is given with Go's crypto/tls client and a tls.Config that sets only the roots
// (the test certificate the CI job made), so that its groups and key shares are Go's defaults: the go-crypto-tls client
// of /tls's group-choice model (checklist row 4.4g.43 reads its ClientHello; row 4.4g.48 sends it to Traefik).
//
//	goclient CAFILE URL...
//
// For each URL it prints one line of JSON, {"url": ..., "go_version": ..., "status": ..., "group": ...}, the group being
// the tls.ConnectionState's CurveID as crypto/tls names it (CurveID.String), and exits non-zero if a request fails.
// HTTP/2 is not attempted (a Transport with its own TLSClientConfig does not), which changes nothing in TLS.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"time"
)

type result struct {
	URL       string `json:"url"`
	GoVersion string `json:"go_version"`
	Status    int    `json:"status"`
	Group     string `json:"group"`
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: goclient CAFILE URL...")
		os.Exit(2)
	}
	pem, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		fmt.Fprintln(os.Stderr, "no certificate in", os.Args[1])
		os.Exit(1)
	}
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true},
	}
	for _, url := range os.Args[2:] {
		resp, err := client.Get(url)
		if err != nil {
			fmt.Fprintln(os.Stderr, url, err)
			os.Exit(1)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.TLS == nil {
			fmt.Fprintln(os.Stderr, url, "no TLS connection state")
			os.Exit(1)
		}
		line, _ := json.Marshal(result{URL: url, GoVersion: runtime.Version(), Status: resp.StatusCode, Group: resp.TLS.CurveID.String()})
		fmt.Println(string(line))
	}
}
