// Writes the ClientHello Go's crypto/tls client sends with a default tls.Config, and the one it sends under
// GODEBUG=tlsdemote256ecc=0, as JSON on stdout (checklist row 4.4g.43):
//
//	[{"client": "go-default", "go_version": "go1.27.5", "godebug": "", "client_hello": "<hex>"},
//	 {"client": "go-tlsdemote256ecc-0", "go_version": "go1.27.5", "godebug": "tlsdemote256ecc=0", "client_hello": "<hex>"}]
//
// The hex is the handshake message (type 1, its 24-bit length and its body), as tools/rustls-hello writes it. Each
// ClientHello is sent over TCP on 127.0.0.1 to a listener of this program's, which reads the first flight's handshake
// records and closes the connection; no handshake is completed and nothing leaves the host.
//
// In Go 1.27.5 (src/crypto/tls/defaults.go) the default groups are curvePreferenceOrder() less the ones
// defaultCurveEnabled() leaves out: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, then P-384, P-521, X25519
// and P-256 (MLKEM1024 is in the order but not enabled by default); with tlsdemote256ecc=0 the classical four are
// X25519, P-256, P-384 and P-521. clientKeyShares (src/crypto/tls/handshake_client.go) sends X25519MLKEM768 and P-384
// shares when no CurvePreferences are set, and with tlsdemote256ecc=0 the first group's share alone, which for the
// hybrid comes with a standalone X25519 share from the same key. The setting is read once, at the first use, so the
// second ClientHello is written by this program run again with the setting in its environment.
//
// SecP256r1MLKEM768 and SecP384r1MLKEM1024 are enabled by default only for a main module whose go line is 1.26 or
// later (tlssecpmlkem, internal/godebugs/table.go), which go.mod's is.
package main

import (
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"time"
)

type hello struct {
	Client      string `json:"client"`
	GoVersion   string `json:"go_version"`
	GODEBUG     string `json:"godebug"`
	ClientHello string `json:"client_hello"`
}

const child = "GO_HELLO_ONE"

// clientHello has a default tls.Config's client (ServerName only) dial a listener on 127.0.0.1, and returns the
// handshake message the listener reads.
func clientHello() ([]byte, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	failed := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			failed <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		message, err := readClientHello(conn)
		if err != nil {
			failed <- err
			return
		}
		got <- message
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	client := tls.Client(conn, &tls.Config{ServerName: "localhost"})
	done := make(chan error, 1)
	go func() { done <- client.Handshake() }()
	select {
	case message := <-got:
		conn.Close()
		<-done // the handshake fails once the listener closes; that is expected
		return message, nil
	case err := <-failed:
		return nil, err
	case err := <-done:
		return nil, fmt.Errorf("the handshake ended before the ClientHello was read: %v", err)
	}
}

// readClientHello reads TLSPlaintext records (type 22, handshake) until they hold one whole handshake message, which
// must be a ClientHello (type 1, 24-bit length).
func readClientHello(r io.Reader) ([]byte, error) {
	var handshake []byte
	for {
		header := make([]byte, 5)
		if _, err := io.ReadFull(r, header); err != nil {
			return nil, err
		}
		if header[0] != 22 {
			return nil, fmt.Errorf("record type %d, not handshake", header[0])
		}
		fragment := make([]byte, int(header[3])<<8|int(header[4]))
		if _, err := io.ReadFull(r, fragment); err != nil {
			return nil, err
		}
		handshake = append(handshake, fragment...)
		if len(handshake) < 4 {
			continue
		}
		if handshake[0] != 1 {
			return nil, errors.New("the first handshake message is not a ClientHello")
		}
		n := 4 + (int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3]))
		if len(handshake) >= n {
			return handshake[:n], nil
		}
	}
}

func one(name string) hello {
	message, err := clientHello()
	if err != nil {
		fmt.Fprintln(os.Stderr, "go-hello:", err)
		os.Exit(1)
	}
	return hello{Client: name, GoVersion: runtime.Version(), GODEBUG: os.Getenv("GODEBUG"), ClientHello: hex.EncodeToString(message)}
}

func main() {
	if name := os.Getenv(child); name != "" {
		if err := json.NewEncoder(os.Stdout).Encode(one(name)); err != nil {
			os.Exit(1)
		}
		return
	}
	if v, set := os.LookupEnv("GODEBUG"); set {
		fmt.Fprintf(os.Stderr, "go-hello: GODEBUG is set (%q); the default ClientHello needs it unset\n", v)
		os.Exit(2)
	}
	hellos := []hello{one("go-default")}
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "go-hello:", err)
		os.Exit(1)
	}
	cmd := exec.Command(self)
	cmd.Env = append(os.Environ(), "GODEBUG=tlsdemote256ecc=0", child+"=go-tlsdemote256ecc-0")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		fmt.Fprintln(os.Stderr, "go-hello: the run with tlsdemote256ecc=0:", err)
		os.Exit(1)
	}
	var demoted hello
	if err := json.Unmarshal(out, &demoted); err != nil {
		fmt.Fprintln(os.Stderr, "go-hello:", err)
		os.Exit(1)
	}
	hellos = append(hellos, demoted)
	if err := json.NewEncoder(os.Stdout).Encode(hellos); err != nil {
		os.Exit(1)
	}
}
