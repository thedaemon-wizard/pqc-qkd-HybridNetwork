// A TLS 1.3 server made with Go's crypto/tls (Go 1.27), for the page's TLS code to reach (checklist row 4.4g.11).
//
// Usage: go run tools/tls/go_keylog_server.go ADDR KEYLOG
//
// It accepts the three hybrids of RFC 10024 (X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024) and
// authenticates with an ML-DSA-65 certificate it makes for itself at start (crypto/mldsa; a self-signed test
// certificate, its key never written anywhere), writing each handshake's secrets to KEYLOG in the NSS key log format.
// src/lib/tls/opensslKeylog.test.ts, run with TLS_INTEROP_PORT, TLS_KEYLOG and TLS_PEER=Go, sends it a ClientHello for
// each hybrid and compares the handshake traffic secrets it computes from the ServerHello with the ones Go logs. It
// prints "listening" once it accepts connections, and serves until it is stopped.
//
// Go built with the FIPS 140-3 Go Cryptographic Module v1.0.0 (some distributions' default) has no ML-DSA; CI's Go
// does, and locally GOFIPS140=latest gives it.
package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"os"
	"time"
)

func main() {
	addr, keylog := os.Args[1], os.Args[2]
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		fmt.Println("ML-DSA-65 key:", err)
		os.Exit(1)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Go crypto/tls test server (simulated)"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		DNSNames:     []string{"localhost"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		fmt.Println("certificate:", err)
		os.Exit(1)
	}
	log, err := os.OpenFile(keylog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		fmt.Println("key log:", err)
		os.Exit(1)
	}
	ln, err := tls.Listen("tcp", addr, &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024},
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		KeyLogWriter:     log,
	})
	if err != nil {
		fmt.Println("listen:", err)
		os.Exit(1)
	}
	fmt.Println("listening")
	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go func() {
			// The client reads the ServerHello and goes: the handshake ends there, after the secrets are logged.
			_ = conn.(*tls.Conn).Handshake()
			conn.Close()
		}()
	}
}
