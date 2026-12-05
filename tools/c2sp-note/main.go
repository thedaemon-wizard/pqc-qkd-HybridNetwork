// The checker of VERIFICATION_CHECKLIST row 4.4h.73 (CI-only): /ca's issuance log checkpoint as a C2SP signed note,
// read by golang.org/x/mod/sumdb/note (the implementation Go 1.27's go command checks sum.golang.org's ML-DSA-44
// signatures with) and by filippo.io/torchwood v0.10.0's cosignature verifier, and the other way round.
//
//	c2sp-note verify <dir>      <dir> is what src/lib/pki/mtcNoteExport.test.ts writes (enterprise-pki/mtc-note)
//	c2sp-note sign <dir> <out>  signs <dir>'s checkpoint with x/mod and with torchwood, for the page to read
//
// verify opens every note of cases.tsv twice with x/mod's note.Open, once with x/mod's own ML-DSA-44 verifiers and once
// with torchwood's, and holds each verdict to the page's; a case the page records as a known difference must still
// differ, and fails if it stops. It then has torchwood verify, with VerifySubtree, the subtree cosignatures the site's
// standalone certificates carry (timestamp zero, draft-ietf-plants-merkle-tree-certs-09 section 5.3.2), and refuse each
// with one byte changed.
package main

import (
	"bufio"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "verify" {
		os.Exit(verify(os.Args[2]))
	}
	if len(os.Args) == 4 && os.Args[1] == "sign" {
		if err := sign(os.Args[2], os.Args[3]); err != nil {
			fmt.Println("FAIL", err)
			os.Exit(1)
		}
		return
	}
	fmt.Fprintln(os.Stderr, "usage: c2sp-note verify <dir> | c2sp-note sign <dir> <out>")
	os.Exit(2)
}

func lines(path string) ([][]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out [][]string
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 1<<20), 1<<24)
	for s.Scan() {
		if t := s.Text(); t != "" {
			out = append(out, strings.Split(t, "\t"))
		}
	}
	return out, s.Err()
}

// verdict maps note.Open's result to the page's words (mtcNote.ts's NoteResult).
func verdict(n *note.Note, err error) string {
	if err == nil {
		names := make([]string, len(n.Sigs))
		for i, s := range n.Sigs {
			names[i] = s.Name
		}
		return "ok:" + strings.Join(names, ",")
	}
	var inv *note.InvalidSignatureError
	var unv *note.UnverifiedNoteError
	switch {
	case errors.As(err, &inv):
		return "invalid signature"
	case errors.As(err, &unv):
		return "unverified note"
	case err.Error() == "malformed note":
		return "malformed note"
	}
	return "error: " + err.Error()
}

func verify(dir string) int {
	vkeys, err := lines(filepath.Join(dir, "vkeys.txt"))
	if err != nil || len(vkeys) != 3 {
		fmt.Println("FAIL vkeys.txt:", err)
		return 1
	}
	var xmod, tw []note.Verifier
	for _, l := range vkeys {
		v, err := note.NewVerifier(l[0])
		if err != nil {
			fmt.Println("FAIL x/mod refuses a vkey:", err)
			return 1
		}
		t, err := torchwood.NewCosignatureVerifier(l[0])
		if err != nil {
			fmt.Println("FAIL torchwood refuses a vkey:", err)
			return 1
		}
		if v.Name() != t.Name() || v.KeyHash() != t.KeyHash() {
			fmt.Println("FAIL x/mod and torchwood read a vkey differently")
			return 1
		}
		xmod = append(xmod, v)
		tw = append(tw, t)
	}
	cases, err := lines(filepath.Join(dir, "cases.tsv"))
	if err != nil || len(cases) == 0 {
		fmt.Println("FAIL cases.tsv:", err)
		return 1
	}
	bad, known, accepted := 0, 0, 0
	for _, c := range cases {
		id, file, page, diff := c[0], c[1], c[2], ""
		if len(c) > 3 {
			diff = c[3]
		}
		msg, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			fmt.Println("FAIL", id, err)
			bad++
			continue
		}
		x := verdict(note.Open(msg, note.VerifierList(xmod...)))
		t := verdict(note.Open(msg, note.VerifierList(tw...)))
		switch {
		case x != t:
			fmt.Printf("FAIL %s: x/mod says %q, torchwood %q\n", id, x, t)
			bad++
		case diff == "" && x != page:
			fmt.Printf("FAIL %s: /ca says %q, x/mod and torchwood %q\n", id, page, x)
			bad++
		case diff != "" && x == page:
			fmt.Printf("FAIL %s: recorded as a known difference (%s), but x/mod and torchwood now agree with /ca (%q): update the record\n", id, diff, x)
			bad++
		case diff != "":
			fmt.Printf("known difference %s (%s): /ca says %q, x/mod and torchwood %q\n", id, diff, page, x)
			known++
		default:
			fmt.Printf("ok   %s: %s\n", id, x)
			if strings.HasPrefix(x, "ok:") {
				accepted++
			}
		}
	}

	subs, err := lines(filepath.Join(dir, "subtrees.tsv"))
	if err != nil || len(subs) == 0 {
		fmt.Println("FAIL subtrees.tsv:", err)
		return 1
	}
	for _, s := range subs {
		origin, vkey := s[0], s[5]
		start, err1 := strconv.ParseInt(s[1], 10, 64)
		end, err2 := strconv.ParseInt(s[2], 10, 64)
		h, err3 := base64.StdEncoding.DecodeString(s[3])
		raw, err4 := base64.StdEncoding.DecodeString(s[6])
		v, err5 := torchwood.NewCosignatureVerifier(vkey)
		if err := errors.Join(err1, err2, err3, err4, err5); err != nil || len(h) != tlog.HashSize || len(raw) < 13 {
			fmt.Println("FAIL subtrees.tsv line:", err)
			bad++
			continue
		}
		var hash tlog.Hash
		copy(hash[:], h)
		// VerifySubtree takes the cosignature as a note signature line: em dash, name, base64(key ID || timestamp || signature).
		line := func(b []byte) []byte { return []byte("\u2014 " + s[4] + " " + base64.StdEncoding.EncodeToString(b) + "\n") }
		if !v.VerifySubtree(origin, start, end, hash, line(raw)) {
			fmt.Printf("FAIL torchwood refuses %s's cosignature on [%d, %d)\n", s[4], start, end)
			bad++
		}
		broken := append([]byte(nil), raw...)
		broken[12+(len(broken)-12)/2] ^= 1
		if v.VerifySubtree(origin, start, end, hash, line(broken)) {
			fmt.Printf("FAIL torchwood accepts %s's cosignature on [%d, %d) with a byte changed\n", s[4], start, end)
			bad++
		}
	}
	if bad > 0 {
		fmt.Printf("%d disagreements\n", bad)
		return 1
	}
	diffs := "known differences"
	if known == 1 {
		diffs = "known difference"
	}
	fmt.Printf("golang.org/x/mod/sumdb/note and torchwood v0.10.0 agree with /ca on %d checkpoint notes (%d accepted, %d refused); torchwood verifies the %d subtree cosignatures the site's standalone certificates carry; %d %s\n",
		len(cases)-known, accepted, len(cases)-known-accepted, len(subs), known, diffs)
	return 0
}

// sign signs <dir>'s checkpoint (the text of checkpoint.note) with an x/mod signer and a torchwood signer, each an
// ML-DSA-44 key from a fixed seed under a documentation name, and writes each note with its vkey.
func sign(dir, out string) error {
	msg, err := os.ReadFile(filepath.Join(dir, "checkpoint.note"))
	if err != nil {
		return err
	}
	split := strings.LastIndex(string(msg), "\n\n")
	if split < 0 {
		return errors.New("checkpoint.note has no blank line")
	}
	text := string(msg[:split+1])
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	seed := func(label string) []byte { h := sha256.Sum256([]byte(label)); return h[:] }

	// x/mod: a signer key of type 0x06 (PRIVATE+KEY+name+keyID+base64(0x06 || seed)), as its generateMLDSA44Key writes.
	const xname = "oid/1.3.6.1.4.1.32473.900.8"
	xpriv, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed("c2sp-note x/mod signer"))
	if err != nil {
		return err
	}
	xpub := append([]byte{6}, xpriv.PublicKey().Bytes()...)
	h := sha256.Sum256(append(append([]byte(xname), '\n'), xpub...))
	xhash := uint32(h[0])<<24 | uint32(h[1])<<16 | uint32(h[2])<<8 | uint32(h[3])
	skey := fmt.Sprintf("PRIVATE+KEY+%s+%08x+%s", xname, xhash, base64.StdEncoding.EncodeToString(append([]byte{6}, seed("c2sp-note x/mod signer")...)))
	xsigner, err := note.NewSigner(skey)
	if err != nil {
		return fmt.Errorf("x/mod signer: %w", err)
	}
	xvkey := fmt.Sprintf("%s+%08x+%s", xname, xhash, base64.StdEncoding.EncodeToString(xpub))
	if _, err := note.NewVerifier(xvkey); err != nil {
		return fmt.Errorf("x/mod refuses its own vkey: %w", err)
	}
	xnote, err := note.Sign(&note.Note{Text: text}, xsigner)
	if err != nil {
		return fmt.Errorf("x/mod signs: %w", err)
	}

	// torchwood: a CosignatureSigner over a crypto/mldsa key.
	const tname = "oid/1.3.6.1.4.1.32473.900.9"
	tpriv, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed("c2sp-note torchwood signer"))
	if err != nil {
		return err
	}
	tsigner, err := torchwood.NewCosignatureSigner(tname, tpriv)
	if err != nil {
		return fmt.Errorf("torchwood signer: %w", err)
	}
	tnote, err := note.Sign(&note.Note{Text: text}, tsigner)
	if err != nil {
		return fmt.Errorf("torchwood signs: %w", err)
	}
	for name, body := range map[string]string{
		"xmod.note": string(xnote), "xmod.vkey": xvkey + "\n",
		"torchwood.note": string(tnote), "torchwood.vkey": tsigner.Verifier().String() + "\n",
	} {
		if err := os.WriteFile(filepath.Join(out, name), []byte(body), 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("x/mod and torchwood v0.10.0 each signed /ca's checkpoint (tree size %s) as %s and %s\n",
		strings.SplitN(text, "\n", 3)[1], xname, tname)
	return nil
}
