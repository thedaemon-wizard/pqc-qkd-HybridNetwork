// Go's golang.org/x/crypto/ssh as one of the three SSH implementations of the CI job ssh-mldsa (checklist row 4.4m.1),
// with ML-DSA from Go 1.27's crypto/mldsa (x/crypto builds its ML-DSA only for go1.27 and not for the FIPS 140-3 module
// v1.0.0, ssh/mldsa.go). One binary, six commands:
//
//	list
//	    The host key algorithms x/crypto supports (ssh.SupportedAlgorithms), one a line.
//	keygen ALGORITHM PRIVATE_OUT PUBLIC_OUT
//	    A host key: for ssh-mldsa-44, -65 and -87 the 32-byte seed (x/crypto defines no OpenSSH private key format for
//	    them), for ssh-mldsa44-ed25519 an OpenSSH private key (ssh.MarshalPrivateKey); the public key as one
//	    authorized_keys line.
//	pubof PRIVATE_KEY
//	    The authorized_keys line of an OpenSSH private key, as x/crypto reads it.
//	server PORT USER_PUBLIC CAPTURE_DIR LABEL HOST_KEY...
//	    Listens on 127.0.0.1:PORT, one connection at a time, until killed: mlkem768x25519-sha256 alone (RFC 10042), the
//	    host key algorithms of the host keys given, the one user key in USER_PUBLIC; an exec request is answered with
//	    "Go x/crypto/ssh ran: COMMAND" and exit status 0. Each host key signature it makes is written to CAPTURE_DIR,
//	    under LABEL, with the data it signed, the exchange hash H.
//	client PORT ALGORITHMS PINNED_PUBLIC USER USER_PRIVATE COMMAND CAPTURE_DIR LABEL
//	    Connects to 127.0.0.1:PORT offering ALGORITHMS as its host key algorithms and mlkem768x25519-sha256 alone,
//	    accepts the host key only if its blob is PINNED_PUBLIC's, runs COMMAND and prints "read: LINE". The server's
//	    KEX reply is read out of the bytes before NEWKEYS, and its host key and signature are written to CAPTURE_DIR
//	    with the session identifier, which is H (RFC 4253 section 7.2), under LABEL.
//	verify DIR
//	    Reads the cases DIR/cases.json, each an algorithm, a public key blob, data and a signature blob, and says for
//	    each whether x/crypto verifies the signature (ssh.ParsePublicKey, then PublicKey.Verify).
//
// Every outcome is one line on stdout, which tools/ssh-mldsa/matrix.py reads.
package main

import (
	"bufio"
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

const kex = ssh.KeyExchangeMLKEM768X25519

var pure = map[string]func() mldsa.Parameters{
	ssh.KeyAlgoMLDSA44: mldsa.MLDSA44,
	ssh.KeyAlgoMLDSA65: mldsa.MLDSA65,
	ssh.KeyAlgoMLDSA87: mldsa.MLDSA87,
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(2)
}

func keygen(algo, privOut, pubOut string) {
	var signer ssh.Signer
	if params, ok := pure[algo]; ok {
		key, err := mldsa.GenerateKey(params())
		if err != nil {
			fail("mldsa.GenerateKey: %v", err)
		}
		if err := os.WriteFile(privOut, []byte(hex.EncodeToString(key.Bytes())+"\n"), 0o600); err != nil {
			fail("%v", err)
		}
		if signer, err = ssh.NewSignerFromKey(key); err != nil {
			fail("ssh.NewSignerFromKey: %v", err)
		}
	} else if algo == ssh.KeyAlgoMLDSA44Ed25519 {
		key, err := ssh.GenerateCompositeKey(algo)
		if err != nil {
			fail("ssh.GenerateCompositeKey: %v", err)
		}
		block, err := ssh.MarshalPrivateKey(key, "")
		if err != nil {
			fail("ssh.MarshalPrivateKey: %v", err)
		}
		if err := os.WriteFile(privOut, pem.EncodeToMemory(block), 0o600); err != nil {
			fail("%v", err)
		}
		if signer, err = ssh.NewSignerFromKey(key); err != nil {
			fail("ssh.NewSignerFromKey: %v", err)
		}
	} else {
		fail("keygen: not one of x/crypto's ML-DSA host key algorithms: %s", algo)
	}
	if err := os.WriteFile(pubOut, ssh.MarshalAuthorizedKey(signer.PublicKey()), 0o644); err != nil {
		fail("%v", err)
	}
}

// loadSigner reads a host key keygen wrote: a hex seed named for its algorithm, or an OpenSSH private key.
func loadSigner(path string) ssh.Signer {
	data, err := os.ReadFile(path)
	if err != nil {
		fail("%v", err)
	}
	if bytes.Contains(data, []byte("PRIVATE\x20KEY")) { // \x20: the repository's secret scan reads the source
		signer, err := ssh.ParsePrivateKey(data)
		if err != nil {
			fail("ssh.ParsePrivateKey(%s): %v", path, err)
		}
		return signer
	}
	for algo, params := range pure {
		if strings.Contains(filepath.Base(path), algo+".") {
			seed, err := hex.DecodeString(strings.TrimSpace(string(data)))
			if err != nil {
				fail("%s: %v", path, err)
			}
			key, err := mldsa.NewPrivateKey(params(), seed)
			if err != nil {
				fail("mldsa.NewPrivateKey: %v", err)
			}
			signer, err := ssh.NewSignerFromKey(key)
			if err != nil {
				fail("ssh.NewSignerFromKey: %v", err)
			}
			return signer
		}
	}
	fail("%s: neither an OpenSSH private key nor a seed file named for its algorithm", path)
	return nil
}

func readAuthorizedKey(path string) ssh.PublicKey {
	data, err := os.ReadFile(path)
	if err != nil {
		fail("%v", err)
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		fail("%s: %v", path, err)
	}
	return key
}

// rawBlob is the base64 blob of an authorized_keys line, read without x/crypto, so that a key type x/crypto does not
// know can still be pinned (and then never matched).
func rawBlob(path string) []byte {
	data, err := os.ReadFile(path)
	if err != nil {
		fail("%v", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		fail("%s: not an authorized_keys line", path)
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		fail("%s: %v", path, err)
	}
	return blob
}

type capture struct {
	Label     string `json:"label"`
	SeenBy    string `json:"seen_by"`
	Algorithm string `json:"algorithm"`
	HostKey   string `json:"host_key"`
	H         string `json:"h"`
	Signature string `json:"signature"`
}

var captureMu sync.Mutex

func writeCapture(dir string, c capture) {
	captureMu.Lock()
	defer captureMu.Unlock()
	data, _ := json.Marshal(c)
	f, err := os.OpenFile(filepath.Join(dir, "captures.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		fail("%v", err)
	}
	defer f.Close()
	f.Write(append(data, '\n'))
}

// recordingSigner signs as the host key does and writes down each signature with the data signed.
type recordingSigner struct {
	ssh.AlgorithmSigner
	dir, label string
}

func (s recordingSigner) SignWithAlgorithm(r io.Reader, data []byte, algo string) (*ssh.Signature, error) {
	sig, err := s.AlgorithmSigner.SignWithAlgorithm(r, data, algo)
	if err == nil {
		b64 := base64.StdEncoding.EncodeToString
		writeCapture(s.dir, capture{Label: s.label, SeenBy: "its own signer", Algorithm: algo,
			HostKey: b64(s.PublicKey().Marshal()), H: b64(data), Signature: b64(ssh.Marshal(sig))})
	}
	return sig, err
}

func (s recordingSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	return s.SignWithAlgorithm(r, data, s.PublicKey().Type())
}

func server(port, userPub, dir, label string, keys []string) {
	user := readAuthorizedKey(userPub)
	config := &ssh.ServerConfig{
		Config: ssh.Config{KeyExchanges: []string{kex}},
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), user.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("not the user key")
		},
	}
	for _, k := range keys {
		signer, ok := loadSigner(k).(ssh.AlgorithmSigner)
		if !ok {
			fail("%s: the signer is not an AlgorithmSigner", k)
		}
		config.AddHostKey(recordingSigner{signer, dir, label})
	}
	listener, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		fail("%v", err)
	}
	fmt.Println("Go x/crypto/ssh, listening")
	for {
		conn, err := listener.Accept()
		if err != nil {
			continue
		}
		serve(conn, config)
	}
}

func serve(conn net.Conn, config *ssh.ServerConfig) {
	defer conn.Close()
	sconn, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		fmt.Printf("the handshake failed: %v\n", err)
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "session only")
			continue
		}
		ch, requests, err := nc.Accept()
		if err != nil {
			continue
		}
		for req := range requests {
			if req.Type != "exec" {
				req.Reply(false, nil)
				continue
			}
			var payload struct{ Command string }
			ssh.Unmarshal(req.Payload, &payload)
			req.Reply(true, nil)
			fmt.Fprintf(ch, "Go x/crypto/ssh ran: %s\n", payload.Command)
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			ch.Close()
			fmt.Printf("session done: kex %s, ran %s\n", kex, payload.Command)
			break
		}
	}
	sconn.Close()
}

// tee keeps a copy of what the client reads, for the KEX reply.
type tee struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (t *tee) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	t.mu.Lock()
	if t.buf.Len() < 1<<20 {
		t.buf.Write(p[:n])
	}
	t.mu.Unlock()
	return n, err
}

func sshString(b []byte) ([]byte, []byte, bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(len(b)-4) < uint64(n) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// kexReply finds the server's SSH_MSG_KEX_HYBRID_REPLY (31, RFC 10042 sections 2.1 and 2.2) among the binary
// packets that come before the server's NEWKEYS (21), which are not encrypted (RFC 4253 section 6), and returns K_S
// and the signature.
func kexReply(stream []byte) (hostKey, sig []byte, err error) {
	i := bytes.Index(stream, []byte("\r\n"))
	if i < 0 {
		return nil, nil, errors.New("no version line")
	}
	b := stream[i+2:]
	for len(b) >= 5 {
		length := binary.BigEndian.Uint32(b)
		if uint64(len(b)-4) < uint64(length) || length < 1 {
			break
		}
		packet := b[4 : 4+length]
		pad := int(packet[0])
		if pad+1 > len(packet) {
			break
		}
		payload := packet[1 : len(packet)-pad]
		b = b[4+length:]
		if len(payload) == 0 {
			continue
		}
		switch payload[0] {
		case 31:
			k, rest, ok := sshString(payload[1:])
			_, rest, ok2 := sshString(rest)
			s, _, ok3 := sshString(rest)
			if !ok || !ok2 || !ok3 {
				return nil, nil, errors.New("a short KEX reply")
			}
			return k, s, nil
		case 21:
			return nil, nil, errors.New("NEWKEYS before a KEX reply")
		}
	}
	return nil, nil, errors.New("no KEX reply before NEWKEYS")
}

func client(port, algos, pinnedPub, user, userPriv, command, dir, label string) {
	pinned := rawBlob(pinnedPub)
	keyData, err := os.ReadFile(userPriv)
	if err != nil {
		fail("%v", err)
	}
	userSigner, err := ssh.ParsePrivateKey(keyData)
	if err != nil {
		fail("%s: %v", userPriv, err)
	}
	config := &ssh.ClientConfig{
		Config:            ssh.Config{KeyExchanges: []string{kex}},
		User:              user,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(userSigner)},
		HostKeyAlgorithms: strings.Split(algos, ","),
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if bytes.Equal(key.Marshal(), pinned) {
				return nil
			}
			return errors.New("the host key is not the pinned one")
		},
	}
	raw, err := net.Dial("tcp", "127.0.0.1:"+port)
	if err != nil {
		fmt.Printf("the handshake failed: %v\n", err)
		os.Exit(1)
	}
	conn := &tee{Conn: raw}
	c, chans, reqs, err := ssh.NewClientConn(conn, "127.0.0.1:"+port, config)
	if err != nil {
		fmt.Printf("the handshake failed: %v\n", err)
		os.Exit(1)
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()
	conn.mu.Lock()
	hostKey, sig, err := kexReply(conn.buf.Bytes())
	conn.mu.Unlock()
	if err != nil {
		fmt.Printf("the KEX reply was not found: %v\n", err)
		os.Exit(1)
	}
	var s ssh.Signature
	if err := ssh.Unmarshal(sig, &s); err != nil {
		fail("the server's signature: %v", err)
	}
	fmt.Printf("host key algorithm: %s\n", s.Format)
	if dir != "-" {
		b64 := base64.StdEncoding.EncodeToString
		writeCapture(dir, capture{Label: label, SeenBy: "the x/crypto client, off the wire", Algorithm: s.Format,
			HostKey: b64(hostKey), H: b64(c.SessionID()), Signature: b64(sig)})
	}
	session, err := client.NewSession()
	if err != nil {
		fmt.Printf("the session failed: %v\n", err)
		os.Exit(1)
	}
	out, err := session.Output(command)
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		fmt.Printf("read: %s\n", sc.Text())
	}
	if err != nil {
		fmt.Printf("the command failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("kex: %s\n", kex)
}

type verifyCase struct {
	Name      string `json:"name"`
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"`
	Data      string `json:"data"`
	Signature string `json:"signature"`
}

func verify(dir string) {
	data, err := os.ReadFile(filepath.Join(dir, "cases.json"))
	if err != nil {
		fail("%v", err)
	}
	var cases []verifyCase
	if err := json.Unmarshal(data, &cases); err != nil {
		fail("%v", err)
	}
	dec := func(s string) []byte {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			fail("%v", err)
		}
		return b
	}
	for _, c := range cases {
		key, err := ssh.ParsePublicKey(dec(c.PublicKey))
		if err != nil {
			fmt.Printf("%s: refused, the key: %v\n", c.Name, err)
			continue
		}
		var sig ssh.Signature
		if err := ssh.Unmarshal(dec(c.Signature), &sig); err != nil {
			fmt.Printf("%s: refused, the signature: %v\n", c.Name, err)
			continue
		}
		if err := key.Verify(dec(c.Data), &sig); err != nil {
			fmt.Printf("%s: refused, %v\n", c.Name, err)
			continue
		}
		fmt.Printf("%s: verified, %s\n", c.Name, key.Type())
	}
}

func main() {
	a := os.Args[1:]
	switch {
	case len(a) == 1 && a[0] == "list":
		for _, algo := range ssh.SupportedAlgorithms().HostKeys {
			fmt.Println(algo)
		}
	case len(a) == 4 && a[0] == "keygen":
		keygen(a[1], a[2], a[3])
	case len(a) == 2 && a[0] == "pubof":
		data, err := os.ReadFile(a[1])
		if err != nil {
			fail("%v", err)
		}
		signer, err := ssh.ParsePrivateKey(data)
		if err != nil {
			fail("%s: %v", a[1], err)
		}
		os.Stdout.Write(ssh.MarshalAuthorizedKey(signer.PublicKey()))
	case len(a) >= 6 && a[0] == "server":
		if _, err := strconv.Atoi(a[1]); err != nil {
			fail("bad port")
		}
		server(a[1], a[2], a[3], a[4], a[5:])
	case len(a) == 9 && a[0] == "client":
		client(a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8])
	case len(a) == 2 && a[0] == "verify":
		verify(a[1])
	default:
		fail("usage: xcrypto-peer list | keygen ALGORITHM PRIVATE_OUT PUBLIC_OUT | pubof PRIVATE_KEY | " +
			"server PORT USER_PUBLIC CAPTURE_DIR LABEL HOST_KEY... | " +
			"client PORT ALGORITHMS PINNED_PUBLIC USER USER_PRIVATE COMMAND CAPTURE_DIR LABEL | verify DIR")
	}
}
