// The checker of VERIFICATION_CHECKLIST row 4.4h.70: Let's Encrypt's Boulder (letsencrypt/boulder, MPL-2.0), the code
// of its Merkle Tree certificate CA, verifies /ca's Merkle Tree certificates with trees/mtx509.VerifyStandalone.
//
// Usage: verify MTC_DIR
//
// MTC_DIR is what src/lib/pki/mtcExport.test.ts wrote (enterprise-pki/mtc): ca.der, cases.tsv and one DER file per
// case. Each certificate is verified against the CA certificate; one line is printed per case, "label<TAB>ok" or
// "label<TAB>refused<TAB>reason". tools/boulder-mtc/verify_agrees.py compares the lines with /ca's own verdicts.
// CI-only: the job enterprise-pki builds it against the Boulder release go.mod pins; nothing of it is shipped.
package main

import (
	"bufio"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/letsencrypt/boulder/trees/mtx509"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: verify MTC_DIR")
		os.Exit(2)
	}
	dir := os.Args[1]
	caDER, err := os.ReadFile(filepath.Join(dir, "ca.der"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		fmt.Fprintln(os.Stderr, "the CA certificate:", err)
		os.Exit(2)
	}
	f, err := os.Open(filepath.Join(dir, "cases.tsv"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		label := strings.Split(sc.Text(), "\t")[0]
		der, err := os.ReadFile(filepath.Join(dir, label+".der"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if err := mtx509.VerifyStandalone(der, ca); err != nil {
			fmt.Printf("%s\trefused\t%s\n", label, strings.ReplaceAll(err.Error(), "\t", " "))
		} else {
			fmt.Printf("%s\tok\n", label)
		}
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
