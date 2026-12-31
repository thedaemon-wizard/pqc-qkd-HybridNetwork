// One TLS connection with Go's defaults: with a host and a port as the client, without as the server on 4433 (../measure.py).
package main

import (
	"crypto/tls"
	"log"
	"net/http"
	"os"
)

func main() {
	if len(os.Args) == 3 {
		// The lab's certificate is its own issuer, and nothing here depends on whom it names.
		c := http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
		r, err := c.Get("https://" + os.Args[1] + ":" + os.Args[2] + "/")
		if err != nil {
			log.Fatal(err)
		}
		r.Body.Close()
		return
	}
	log.Fatal(http.ListenAndServeTLS(":4433", "/lab/tls.crt", "/lab/tls.key", nil))
}
