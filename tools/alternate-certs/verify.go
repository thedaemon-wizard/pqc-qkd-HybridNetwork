// Go's crypto/x509 on one TLS server certificate, for verifiers_agree.py: go run verify.go ROOT LEAF HOST.
// It exits 0 if Certificate.Verify takes LEAF for HOST under ROOT now, and 1 with its error if not.
package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
)

func read(path string) *x509.Certificate {
	b, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	block, _ := pem.Decode(b)
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		panic(err)
	}
	return c
}

func main() {
	roots := x509.NewCertPool()
	roots.AddCert(read(os.Args[1]))
	if _, err := read(os.Args[2]).Verify(x509.VerifyOptions{Roots: roots, DNSName: os.Args[3]}); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}
