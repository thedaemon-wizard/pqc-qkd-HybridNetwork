// One end of a TLS 1.3 handshake between two Go releases, each with a default tls.Config (checklist row 4.4g.53).
//
//	go-skew serve ADDR    listens with a throwaway ECDSA P-256 certificate
//	go-skew dial ADDR     handshakes, and prints the group the ServerHello names and the HelloRetryRequests before it
//
// The group is read from the ServerHello on the wire: tls.ConnectionState names it only from Go 1.25, and this has to
// build with Go 1.23. run.sh builds it and runs every pair.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

// tap keeps what the server sends.
type tap struct {
	net.Conn
	seen bytes.Buffer
}

func (t *tap) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	t.seen.Write(p[:n])
	return n, err
}

// The random of a ServerHello that is a HelloRetryRequest: SHA-256 of "HelloRetryRequest" (RFC 9846 section 4.2.3).
var retryRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// selectedGroup reads the records the server sent, each holding one ServerHello at its start, as Go and OpenSSL write
// them, and returns the group in the ServerHello's key_share and the number of HelloRetryRequests before it.
func selectedGroup(stream []byte) (group uint16, retries int, err error) {
	for len(stream) >= 5 {
		n := int(binary.BigEndian.Uint16(stream[3:5]))
		if len(stream) < 5+n {
			break
		}
		record, body := stream[0], stream[5:5+n]
		stream = stream[5+n:]
		if record != 22 || len(body) < 39 || body[0] != 2 {
			continue
		}
		if bytes.Equal(body[6:38], retryRandom) {
			retries++
			continue
		}
		at := 39 + int(body[38]) + 3 // the session id, the cipher suite and the compression method
		end := at + 2 + int(binary.BigEndian.Uint16(body[at:]))
		for at += 2; at < end; at += 4 + int(binary.BigEndian.Uint16(body[at+2:])) {
			if binary.BigEndian.Uint16(body[at:]) == 51 {
				return binary.BigEndian.Uint16(body[at+4:]), retries, nil
			}
		}
	}
	return 0, retries, errors.New("no ServerHello with a key_share")
}

func serve(addr string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	config := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		_ = tls.Server(conn, config).Handshake() // the dialler reports; a port probe fails here
		_ = conn.Close()
	}
}

func dial(addr string) error {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	t := &tap{Conn: conn}
	// The certificate is a throwaway of the listener's own: only the groups are looked at.
	if err := tls.Client(t, &tls.Config{ServerName: "localhost", InsecureSkipVerify: true}).Handshake(); err != nil {
		return err
	}
	group, retries, err := selectedGroup(t.seen.Bytes())
	if err != nil {
		return err
	}
	fmt.Printf("0x%04x %d\n", group, retries)
	return nil
}

func main() {
	run := map[string]func(string) error{"serve": serve, "dial": dial}
	if len(os.Args) != 3 || run[os.Args[1]] == nil {
		fmt.Fprintln(os.Stderr, "usage: go-skew serve|dial ADDR")
		os.Exit(2)
	}
	if err := run[os.Args[1]](os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "go-skew:", err)
		os.Exit(1)
	}
}
