// Go's crypto/tls as the peer of src/lib/tls/clientAuthInterop.test.ts, which starts it with test certificates and keys it
// made for the run (checklist row 4.4g.55):
//
//	go-client-auth server PORT CERT KEY CLIENT_CA required|optional
//	go-client-auth client PORT ROOT_CA [CERT KEY]
//
// The server takes TLS 1.3 connections on 127.0.0.1 until it is stopped, asks each client for a certificate that
// CLIENT_CA issued (RequireAndVerifyClientCert, or VerifyClientCertIfGiven for "optional"), and answers one line with the
// line reversed. The client, which trusts ROOT_CA, sends one line and prints the answer, or the alert that came instead,
// and then exits 1.
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"time"
)

func check(err error) {
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

func pool(file string) *x509.CertPool {
	pem, err := os.ReadFile(file)
	check(err)
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(pem) {
		check(fmt.Errorf("%s: no certificate", file))
	}
	return p
}

func serve(raw net.Conn, config *tls.Config) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	conn := tls.Server(raw, config)
	if err := conn.Handshake(); err != nil {
		fmt.Println("refused:", err)
		// Read on until the client closes: closing over unread data would reset the connection, and could lose the alert.
		_ = raw.(*net.TCPConn).CloseWrite()
		_, _ = io.Copy(io.Discard, raw)
		return
	}
	fmt.Println("accepted, certificates:", len(conn.ConnectionState().PeerCertificates))
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return
	}
	line = line[:len(line)-1]
	slices.Reverse(line)
	_, _ = conn.Write(append(line, '\n'))
}

func main() {
	args := os.Args[1:]
	addr := "127.0.0.1:" + args[1]
	if args[0] == "server" {
		cert, err := tls.LoadX509KeyPair(args[2], args[3])
		check(err)
		config := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientCAs: pool(args[4]),
			ClientAuth: tls.RequireAndVerifyClientCert}
		if args[5] == "optional" {
			config.ClientAuth = tls.VerifyClientCertIfGiven
		}
		ln, err := net.Listen("tcp", addr)
		check(err)
		for {
			raw, err := ln.Accept()
			check(err)
			go serve(raw, config)
		}
	}
	// The page's end entity names no host, so the chain alone is checked, in VerifyConnection.
	roots := pool(args[2])
	config := &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, VerifyConnection: func(s tls.ConnectionState) error {
		_, err := s.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots})
		return err
	}}
	if len(args) > 3 {
		cert, err := tls.LoadX509KeyPair(args[3], args[4])
		check(err)
		config.Certificates = []tls.Certificate{cert}
	}
	conn, err := tls.Dial("tcp", addr, config)
	check(err)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, err = fmt.Fprintln(conn, "a line from the client")
	check(err)
	answer, err := bufio.NewReader(conn).ReadString('\n')
	check(err)
	fmt.Print("read: ", answer)
}
