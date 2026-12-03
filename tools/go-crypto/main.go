// The OpenPGP lab's objects (RFC 9980 on RFC 9580's version 6 keys) read by go-crypto 1.5.2 (ProtonMail/go-crypto at its
// v1.5.2 commit, submodules/go-crypto, its openpgp/v2 package), and go-crypto's own made for the lab to read: checklist
// row 4.4i.10. Run as `go run . <PGP_EXPORT_DIR>/pgp <out-dir>` in tools/go-crypto, whose go.mod points the module at
// the submodule, after src/lib/pgp/pgpExport.test.ts wrote the first directory.
//
// It checks, each with go-crypto's own code:
//
//	each certificate  Alice's, Bob's and Carol's: a version 6 primary key of algorithm 30 and one subkey of 35, with the
//	                  page's fingerprints, one direct key and one subkey binding signature, both verifying;
//	the secret keys   Alice's and Bob's: the keys of their certificates, unencrypted;
//	the message       one version 6 PKESK of algorithm 35 naming Bob's subkey by fingerprint; the session key Bob's
//	                  subkey unwraps is the one the page used; Bob decrypts the message to the text, Alice's signature
//	                  verifying, and not with Carol's key in Alice's place; Alice's key cannot decrypt it;
//	the detached      Alice's signature over the text verifies, and not with Carol's key or over another text;
//	each broken file  a message the page broke is refused where the page's own read stops (the session key or the
//	                  data), and a detached signature the page broke does not verify.
//
// Then it makes a key of its own (version 6, ML-DSA-65+Ed25519 with an ML-KEM-768+X25519 subkey, no User ID), a
// message encrypted to the page's Bob and signed with that key, which it first reads back itself with the page's Bob,
// and a detached text signature, for src/lib/pgp/pgpFromGoCrypto.test.ts to read. go-crypto marks its post-quantum
// support experimental. Exit status 1 if any check fails.
package main

import (
	"bytes"
	"crypto"
	_ "crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

var run, failed int

// RFC 9980's composite algorithms, named once.
const (
	mldsa65  = packet.PubKeyAlgoMldsa65Ed25519
	mlkem768 = packet.PubKeyAlgoMlkem768X25519
)

func check(ok bool, what string) {
	run++
	if ok {
		fmt.Println("ok   " + what)
	} else {
		fmt.Println("FAIL " + what)
		failed++
	}
}

func because(err error) string {
	if err == nil {
		return ""
	}
	return ": " + err.Error()
}

func keyring(path string) (openpgp.EntityList, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return openpgp.ReadArmoredKeyRing(f)
}

func dearmor(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	block, err := armor.Decode(f)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(block.Body)
}

var config = &packet.Config{
	V6Keys:          true,
	Algorithm:       mldsa65,
	DefaultHash:     crypto.SHA3_256,
	DefaultCipher:   packet.CipherAES256,
	AEADConfig:      &packet.AEADConfig{DefaultMode: packet.AEADModeOCB},
	CacheSessionKey: true,
}

// A certificate the page made: version 6 keys of algorithms 30 and 35, the page's fingerprints, both self-signatures.
func certificate(dir, name string, expect map[string]any) *openpgp.Entity {
	ring, err := keyring(filepath.Join(dir, name+".cert.asc"))
	if err != nil || len(ring) != 1 {
		check(false, fmt.Sprintf("go-crypto reads %s's certificate as one key%s", name, because(err)))
		return nil
	}
	e := ring[0]
	want, _ := expect[name].(map[string]any)
	check(e.PrimaryKey.Version == 6 && e.PrimaryKey.PubKeyAlgo == mldsa65,
		name+"'s primary key is version 6, algorithm 30 (ML-DSA-65+Ed25519)")
	check(hex.EncodeToString(e.PrimaryKey.Fingerprint) == want["primary"], name+"'s primary fingerprint is the page's")
	check(len(e.Subkeys) == 1, name+"'s certificate holds one subkey")
	if len(e.Subkeys) == 1 {
		sub := e.Subkeys[0]
		check(sub.PublicKey.Version == 6 && sub.PublicKey.PubKeyAlgo == mlkem768,
			name+"'s subkey is version 6, algorithm 35 (ML-KEM-768+X25519)")
		if name != "carol" {
			check(hex.EncodeToString(sub.PublicKey.Fingerprint) == want["subkey"], name+"'s subkey fingerprint is the page's")
		}
		check(len(sub.Bindings) == 1, name+"'s subkey has one binding signature")
		_, err := sub.Verify(time.Now(), config)
		check(err == nil, "go-crypto verifies "+name+"'s subkey binding signature"+because(err))
	}
	check(len(e.DirectSignatures) == 1, name+"'s primary key has one direct key signature")
	_, err = e.VerifyPrimaryKey(time.Now(), config)
	check(err == nil, "go-crypto verifies "+name+"'s direct key signature"+because(err))
	return e
}

func secretKey(dir, name string, cert *openpgp.Entity) openpgp.EntityList {
	ring, err := keyring(filepath.Join(dir, name+".key.asc"))
	if err != nil || len(ring) != 1 {
		check(false, fmt.Sprintf("go-crypto reads %s's secret key%s", name, because(err)))
		return nil
	}
	e := ring[0]
	same := cert != nil && bytes.Equal(e.PrimaryKey.Fingerprint, cert.PrimaryKey.Fingerprint) && len(e.Subkeys) == 1 &&
		len(cert.Subkeys) == 1 && bytes.Equal(e.Subkeys[0].PublicKey.Fingerprint, cert.Subkeys[0].PublicKey.Fingerprint)
	check(same, name+"'s secret key holds the keys of "+name+"'s certificate")
	plain := e.PrivateKey != nil && !e.PrivateKey.Encrypted && len(e.Subkeys) == 1 && e.Subkeys[0].PrivateKey != nil &&
		!e.Subkeys[0].PrivateKey.Encrypted
	check(plain, name+"'s secret keys are unencrypted (no passphrase)")
	return ring
}

// The message's PKESKs, read packet by packet.
func pkesks(path string) ([]*packet.EncryptedKey, error) {
	raw, err := dearmor(path)
	if err != nil {
		return nil, err
	}
	var out []*packet.EncryptedKey
	r := packet.NewReader(bytes.NewReader(raw))
	for {
		p, err := r.Next()
		if err != nil {
			return out, nil
		}
		if ek, ok := p.(*packet.EncryptedKey); ok {
			out = append(out, ek)
			continue
		}
		return out, nil
	}
}

// The session key Bob's subkey unwraps from the message's first PKESK, or why it does not.
func unwrap(path string, bob openpgp.EntityList) ([]byte, error) {
	eks, err := pkesks(path)
	if err != nil {
		return nil, err
	}
	if len(eks) == 0 {
		return nil, fmt.Errorf("no PKESK")
	}
	if len(bob) != 1 || len(bob[0].Subkeys) != 1 {
		return nil, fmt.Errorf("no subkey of Bob's")
	}
	if err := eks[0].Decrypt(bob[0].Subkeys[0].PrivateKey, config); err != nil {
		return nil, err
	}
	return eks[0].Key, nil
}

type read struct {
	data     []byte
	verified bool
	signer   []byte
	session  []byte
}

// A message read with `ring` (the keys to decrypt with and the keys to verify with): its text, whether a signature
// verified and whose, and the session key; or why it was refused, and in which call.
func readMessage(path string, ring openpgp.EntityList) (*read, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	block, err := armor.Decode(f)
	if err != nil {
		return nil, err
	}
	md, err := openpgp.ReadMessage(block.Body, ring, nil, config)
	if err != nil {
		return nil, fmt.Errorf("decrypting: %w", err)
	}
	data, err := io.ReadAll(md.UnverifiedBody)
	if err != nil {
		return nil, fmt.Errorf("reading: %w", err)
	}
	out := &read{data: data, verified: md.IsSigned && md.IsVerified && md.SignatureError == nil, session: md.SessionKey}
	if out.verified && md.SignedBy != nil {
		out.signer = md.SignedBy.PublicKey.Fingerprint
	}
	return out, nil
}

func detachedVerifies(sigPath string, ring openpgp.EntityList, data []byte) bool {
	sig, err := dearmor(sigPath)
	if err != nil {
		return false
	}
	_, _, err = openpgp.VerifyDetachedSignature(ring, bytes.NewReader(data), bytes.NewReader(sig), config)
	return err == nil
}

func armored(blockType string, write func(io.Writer) error) ([]byte, error) {
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, blockType, nil)
	if err != nil {
		return nil, err
	}
	if err := write(w); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// go-crypto's own key, message to the page's Bob and detached text signature, for the page to read.
func makeOwn(out string, bobCert *openpgp.Entity, bobKey openpgp.EntityList) error {
	own, err := openpgp.NewEntityWithoutId(config)
	if err != nil {
		return err
	}
	check(own.PrimaryKey.Version == 6 && own.PrimaryKey.PubKeyAlgo == mldsa65 && len(own.Subkeys) == 1 &&
		own.Subkeys[0].PublicKey.PubKeyAlgo == mlkem768,
		"go-crypto made a version 6 ML-DSA-65+Ed25519 key with an ML-KEM-768+X25519 subkey")
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	cert, err := armored(openpgp.PublicKeyType, own.Serialize)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "gocrypto.cert.asc"), cert, 0o644); err != nil {
		return err
	}
	text := []byte("Signed and encrypted by go-crypto 1.5.2\n")
	if err := os.WriteFile(filepath.Join(out, "gocrypto.text.txt"), text, 0o644); err != nil {
		return err
	}
	message, err := armored(openpgp.MessageType, func(w io.Writer) error {
		pt, err := openpgp.Encrypt(w, []*openpgp.Entity{bobCert}, nil, []*openpgp.Entity{own}, &openpgp.FileHints{}, config)
		if err != nil {
			return err
		}
		if _, err := pt.Write(text); err != nil {
			return err
		}
		return pt.Close()
	})
	if err != nil {
		return err
	}
	messagePath := filepath.Join(out, "gocrypto.message.asc")
	if err := os.WriteFile(messagePath, message, 0o644); err != nil {
		return err
	}
	back, err := readMessage(messagePath, append(append(openpgp.EntityList{}, bobKey...), own))
	check(err == nil && bytes.Equal(back.data, text) && back.verified,
		"go-crypto reads its own message back with the page's Bob, its signature verifying"+because(err))
	sig, err := armored(openpgp.SignatureType, func(w io.Writer) error {
		return openpgp.DetachSignWithParams(w, []*openpgp.Entity{own}, bytes.NewReader(text),
			&openpgp.SignParams{TextSig: true, Config: config})
	})
	if err != nil {
		return err
	}
	sigPath := filepath.Join(out, "gocrypto.detached.asc")
	if err := os.WriteFile(sigPath, sig, 0o644); err != nil {
		return err
	}
	check(detachedVerifies(sigPath, openpgp.EntityList{own}, text), "go-crypto's own detached text signature verifies in go-crypto")
	return nil
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: gocrypto-agrees <PGP_EXPORT_DIR>/pgp <out-dir>")
		os.Exit(2)
	}
	dir, out := os.Args[1], os.Args[2]
	var expect map[string]any
	raw, err := os.ReadFile(filepath.Join(dir, "expect.json"))
	if err == nil {
		err = json.Unmarshal(raw, &expect)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "expect.json:", err)
		os.Exit(2)
	}
	text, err := os.ReadFile(filepath.Join(dir, "text.txt"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "text.txt:", err)
		os.Exit(2)
	}
	pageSession, _ := hex.DecodeString(fmt.Sprint(expect["session_key"]))

	alice := certificate(dir, "alice", expect)
	bob := certificate(dir, "bob", expect)
	carol := certificate(dir, "carol", expect)
	aliceKey := secretKey(dir, "alice", alice)
	bobKey := secretKey(dir, "bob", bob)
	if alice == nil || bob == nil || carol == nil || aliceKey == nil || bobKey == nil {
		fmt.Printf("%d checks, %d failed\n", run, max(failed, 1))
		os.Exit(1)
	}

	// The message.
	messagePath := filepath.Join(dir, "message.asc")
	eks, err := pkesks(messagePath)
	check(err == nil && len(eks) == 1 && eks[0].Version == 6 && eks[0].Algo == mlkem768,
		"the message has one version 6 PKESK of algorithm 35"+because(err))
	check(len(eks) == 1 && bytes.Equal(eks[0].KeyFingerprint, bob.Subkeys[0].PublicKey.Fingerprint),
		"the PKESK names Bob's subkey by its fingerprint")
	key, err := unwrap(messagePath, bobKey)
	switch {
	case err != nil:
		check(false, "the session key Bob's subkey unwraps is the one the page used: "+err.Error())
	case !bytes.Equal(key, pageSession):
		check(false, "the session key Bob's subkey unwraps is the one the page used (it unwrapped another key)")
	default:
		check(true, "the session key Bob's subkey unwraps is the one the page used")
	}
	withAlice := append(append(openpgp.EntityList{}, bobKey...), alice)
	r, err := readMessage(messagePath, withAlice)
	check(err == nil && bytes.Equal(r.data, text) && r.verified && bytes.Equal(r.signer, alice.PrimaryKey.Fingerprint),
		"Bob decrypts the message to the text, Alice's signature verifying with her primary key"+because(err))
	check(err == nil && bytes.Equal(r.session, pageSession), "the session key go-crypto used to decrypt is the page's")
	withCarol := append(append(openpgp.EntityList{}, bobKey...), carol)
	r2, err2 := readMessage(messagePath, withCarol)
	check(err2 == nil && bytes.Equal(r2.data, text) && !r2.verified,
		"with Carol's key in Alice's place, the message decrypts but its signature does not verify"+because(err2))
	_, err3 := readMessage(messagePath, append(append(openpgp.EntityList{}, aliceKey...), alice))
	check(err3 != nil && strings.HasPrefix(err3.Error(), "decrypting"), "Alice's key cannot decrypt it"+because(err3))

	// The detached signature.
	detached := filepath.Join(dir, "detached.asc")
	check(detachedVerifies(detached, openpgp.EntityList{alice}, text), "Alice's detached signature verifies over the text")
	check(!detachedVerifies(detached, openpgp.EntityList{carol}, text), "it does not verify with Carol's key")
	check(!detachedVerifies(detached, openpgp.EntityList{alice}, append(append([]byte{}, text...), '!')),
		"it does not verify over another text")

	// Each broken file, refused where the page's own read stops.
	var broken []string
	if list, ok := expect["broken"].([]any); ok {
		for _, b := range list {
			broken = append(broken, fmt.Sprint(b))
		}
	}
	messages, signatures := 0, 0
	for _, name := range broken {
		path := filepath.Join(dir, name)
		if strings.HasPrefix(name, "broken-message-") {
			atTheData := name == "broken-message-seipd.asc"
			_, uerr := unwrap(path, bobKey)
			_, rerr := readMessage(path, withAlice)
			ok := rerr != nil && (uerr == nil) == atTheData
			why := "it was read"
			switch {
			case uerr != nil && !atTheData:
				why = "Bob's subkey unwraps no session key (" + uerr.Error() + ")"
			case uerr == nil && rerr != nil && atTheData:
				why = "the session key unwraps, the data does not authenticate (" + rerr.Error() + ")"
			case rerr != nil:
				why = fmt.Sprintf("unwrapping: %v; reading: %v", uerr, rerr)
			}
			check(ok, name+" is refused: "+why)
			messages++
		} else {
			check(!detachedVerifies(path, openpgp.EntityList{alice}, text), name+" does not verify")
			signatures++
		}
	}
	check(messages == 4 && signatures == 3, "four broken messages and three broken detached signatures were read")

	if err := makeOwn(out, bob, bobKey); err != nil {
		check(false, "go-crypto makes its own key, message and detached signature: "+err.Error())
	} else {
		check(true, "go-crypto wrote its certificate, a message to Bob and a detached signature to "+out)
	}

	fmt.Printf("%d checks, %d failed\n", run, failed)
	if failed > 0 {
		os.Exit(1)
	}
	fmt.Println("go-crypto 1.5.2 agrees with the OpenPGP lab: three certificates and two secret keys read, the message decrypted " +
		"with the page's session key and Alice's signature verifying, the detached signature, and seven broken files refused; " +
		"it made a key, a message to Bob and a detached signature for the lab to read")
}
