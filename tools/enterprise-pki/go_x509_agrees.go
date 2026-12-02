// The Go standard library's crypto/x509 (Go 1.27) checks the ML-DSA hierarchies /ca makes (checklist row 4.4h.33).
//
// Usage: go run tools/enterprise-pki/go_x509_agrees.go PKI_DIR
//
// PKI_DIR is the enterprise-pki/ that src/lib/pki/enterprisePkiExport.test.ts writes. Go reads ML-DSA keys and
// signatures (crypto/mldsa, FIPS 204) but no composite of RFC 10073 and no ML-KEM key, so it reads the hierarchies of
// cases.tsv whose four tiers are ML-DSA alone. For each it reports what crypto/x509 says of the path from the root to
// the end entity (Certificate.Verify, the root the only root and the two CAs the intermediates, a minute after the
// hierarchy was made), of each certificate's signature under its issuer (CheckSignatureFrom), of each request's
// signature under its own key (CertificateRequest.CheckSignature), of the issuing CA's CRL (its signature by
// RevocationList.CheckSignatureFrom, whether it is current, and whether the end entity is on it). Go's x509 does no
// revocation in Verify, so the CRL's checks are made apart. What it says of each case is pinned in EXPECTED, with why
// it differs from /ca where it does.
//
// Go built with the FIPS 140-3 Go Cryptographic Module v1.0.0 (some distributions' default, GOFIPS140=certified) has
// no ML-DSA; CI's Go does, and locally GOFIPS140=latest gives it.
//
// It prints one line per case and, if every one is as pinned, a summary; it exits 1 otherwise.
package main

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var tiers = []string{"root", "intermediate", "issuing", "end-entity"}

// EXPECTED is what Go's crypto/x509 says of each ML-DSA hierarchy, as the first run found it (2026-12-02, Go 1.27.4).
// Each of /ca's breakages is refused where Go looks, but two: an end entity outliving its issuer, a CA practice that
// RFC 5280 does not make a rule, and a CRL number that does not increase, which only a relying party that remembers the
// last number can tell; Bouncy Castle and OpenSSL pass both too (rows 4.4h.4 and 4.4h.6).
var EXPECTED = map[string]string{
	"ml-dsa-good": "path ok; signatures ok; requests ok; CRL signature ok, current true, end entity on it false",
	// The changed byte breaks the signature's encoding (its hint), which ML-DSA.Verify refuses before the arithmetic.
	"ml-dsa-request-signature": "no end entity; signatures ok; requests end-entity error: x509: ML-DSA verification failure: mldsa: invalid signature encoding; CRL signature ok, current true, end entity on it false",
	// An intermediate without cA: Go builds no chain through it, and refuses its signature on the issuing CA.
	"ml-dsa-intermediate-not-ca": "path unknown authority; signatures issuing constraint violation; requests ok; CRL signature ok, current true, end entity on it false",
	"ml-dsa-path-length":         "path too many intermediates; signatures ok; requests ok; CRL signature ok, current true, end entity on it false",
	"ml-dsa-beyond-issuer":       "path ok; signatures ok; requests ok; CRL signature ok, current true, end entity on it false",
	// An issuing CA without keyCertSign: Go builds no chain through it, and refuses its signature on the end entity.
	"ml-dsa-no-cert-sign":  "path unknown authority; signatures end-entity constraint violation; requests ok; CRL signature ok, current true, end entity on it false",
	"ml-dsa-revoked":       "path ok; signatures ok; requests ok; CRL signature ok, current true, end entity on it true",
	"ml-dsa-stale-crl":     "path ok; signatures ok; requests ok; CRL signature ok, current false, end entity on it false",
	"ml-dsa-crl-other-key": "path ok; signatures ok; requests ok; CRL signature error: x509: ML-DSA verification failure: mldsa: invalid signature, current true, end entity on it false",
	"ml-dsa-crl-number":    "path ok; signatures ok; requests ok; CRL signature ok, current true, end entity on it false",
	// An issuing CA without cRLSign: Go refuses its signature on the CRL.
	"ml-dsa-no-crl-sign": "path ok; signatures ok; requests ok; CRL signature constraint violation, current true, end entity on it false",
}

func readPEM(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM block", path)
	}
	return block.Bytes, nil
}

// kind names an error by its type and reason, without the parts that vary (names, times).
func kind(err error) string {
	if err == nil {
		return "ok"
	}
	var inv x509.CertificateInvalidError
	if errors.As(err, &inv) {
		return map[x509.InvalidReason]string{
			x509.NotAuthorizedToSign:  "not authorized to sign",
			x509.Expired:              "expired or not yet valid",
			x509.TooManyIntermediates: "too many intermediates",
			x509.IncompatibleUsage:    "incompatible usage",
		}[inv.Reason]
	}
	var ua x509.UnknownAuthorityError
	if errors.As(err, &ua) {
		return "unknown authority"
	}
	if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return "unsupported algorithm"
	}
	var cv x509.ConstraintViolationError
	if errors.As(err, &cv) {
		return "constraint violation"
	}
	return "error: " + err.Error()
}

func main() {
	dir := os.Args[1]
	cases, err := os.ReadFile(filepath.Join(dir, "cases.tsv"))
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	seen := map[string]string{}
	var order []string
	for _, line := range strings.Split(strings.TrimSpace(string(cases)), "\n") {
		f := strings.Split(line, "\t")
		name, algs := f[0], f[4]
		if strings.Contains(algs, "id-") { // a composite tier: Go's x509 has none
			continue
		}
		ms, _ := strconv.ParseInt(f[3], 10, 64)
		at := time.UnixMilli(ms).Add(time.Minute)
		certs := map[int]*x509.Certificate{}
		for i, t := range tiers {
			der, err := readPEM(filepath.Join(dir, "hierarchies", fmt.Sprintf("%s-%d-%s.pem", name, i, t)))
			if err != nil {
				continue
			}
			c, err := x509.ParseCertificate(der)
			if err != nil {
				seen[name] = "parse " + t + ": " + err.Error()
				break
			}
			certs[i] = c
		}
		var parts []string
		if ee, ok := certs[3]; ok {
			roots, inter := x509.NewCertPool(), x509.NewCertPool()
			roots.AddCert(certs[0])
			inter.AddCert(certs[1])
			inter.AddCert(certs[2])
			_, err := ee.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
			parts = append(parts, "path "+kind(err))
		} else {
			parts = append(parts, "no end entity")
		}
		var sigs []string
		for i := 1; i < 4; i++ {
			if c, ok := certs[i]; ok {
				if err := c.CheckSignatureFrom(certs[i-1]); err != nil {
					sigs = append(sigs, tiers[i]+" "+kind(err))
				}
			}
		}
		if len(sigs) == 0 {
			sigs = []string{"ok"}
		}
		parts = append(parts, "signatures "+strings.Join(sigs, ", "))
		var reqs []string
		for i := 1; i < 4; i++ {
			der, err := readPEM(filepath.Join(dir, "hierarchies", fmt.Sprintf("%s-%d-%s-request.pem", name, i, tiers[i])))
			if err != nil {
				continue
			}
			r, err := x509.ParseCertificateRequest(der)
			if err == nil {
				err = r.CheckSignature()
			}
			if err != nil {
				reqs = append(reqs, tiers[i]+" "+kind(err))
			}
		}
		if len(reqs) == 0 {
			reqs = []string{"ok"}
		}
		parts = append(parts, "requests "+strings.Join(reqs, ", "))
		if der, err := readPEM(filepath.Join(dir, "hierarchies", name+"-crl.pem")); err == nil && certs[2] != nil {
			crl, err := x509.ParseRevocationList(der)
			if err != nil {
				parts = append(parts, "CRL parse: "+err.Error())
			} else {
				current := !at.Before(crl.ThisUpdate) && at.Before(crl.NextUpdate)
				revoked := false
				if ee, ok := certs[3]; ok {
					for _, e := range crl.RevokedCertificateEntries {
						if e.SerialNumber.Cmp(ee.SerialNumber) == 0 {
							revoked = true
						}
					}
				}
				parts = append(parts, fmt.Sprintf("CRL signature %s, current %v, end entity on it %v", kind(crl.CheckSignatureFrom(certs[2])), current, revoked))
			}
		}
		if _, done := seen[name]; !done {
			seen[name] = strings.Join(parts, "; ")
		}
		order = append(order, name)
	}
	bad := 0
	for _, name := range order {
		want, pinned := EXPECTED[name]
		mark := "ok  "
		if !pinned || want != seen[name] {
			mark = "FAIL"
			bad++
		}
		fmt.Printf("%s %s: %s\n", mark, name, seen[name])
		if pinned && want != seen[name] {
			fmt.Printf("     pinned: %s\n", want)
		}
	}
	if bad > 0 || len(order) == 0 || len(order) != len(EXPECTED) {
		fmt.Printf("%d disagreements\n", bad)
		os.Exit(1)
	}
	fmt.Printf("Go's crypto/x509 (%s) says of /ca's %d ML-DSA hierarchies what is pinned\n", strings.Fields(strings.TrimPrefix(runtime.Version(), "go"))[0], len(order))
}
