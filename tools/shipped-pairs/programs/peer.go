// One TLS connection with Go's defaults: with a host and a port as the client, without as the server on 4433 (../measure.py).
// With LAB_CA, the file of an authority, the client checks the certificate and the name lab.example (../certificates.py).
package main

import (
	"crypto/tls"
	"crypto/x509"
	"log"
	"net/http"
	"os"
)

func main() {
	if len(os.Args) == 3 {
		// Without one the lab's certificate is its own issuer, and nothing here depends on whom it names.
		check := &tls.Config{InsecureSkipVerify: true}
		if ca, err := os.ReadFile(os.Getenv("LAB_CA")); err == nil {
			check = &tls.Config{RootCAs: x509.NewCertPool(), ServerName: "lab.example"}
			if !check.RootCAs.AppendCertsFromPEM(ca) {
				log.Fatal("the authority's file holds no certificate that Go can read")
			}
		}
		c := http.Client{Transport: &http.Transport{TLSClientConfig: check}}
		r, err := c.Get("https://" + os.Args[1] + ":" + os.Args[2] + "/")
		if err != nil {
			log.Fatal(err)
		}
		r.Body.Close()
		return
	}
	log.Fatal(http.ListenAndServeTLS(":4433", "/lab/tls.crt", "/lab/tls.key", nil))
}
