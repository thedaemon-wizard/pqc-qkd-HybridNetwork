// The client of VERIFICATION_CHECKLIST row 4.4h.87 (CI-only): eggsampler/acme v3.9.0, the ACME client library that
// gained ML-DSA account keys in that release (eggsampler/acme#34, through Go 1.27's crypto/mldsa), gets a certificate
// from /ca's ACME server model, rolls the account over to a new key and revokes the certificate, then again.
//
//	eggsampler-acme -directory URL -ca FILE -account ML-DSA-44|ML-DSA-65|ML-DSA-87|ES256 -certificate ML-DSA-44|...
//	                -http 127.0.0.1:PORT -out DIR [-domain lab.example] [-reason N]
//
// It registers the account, orders the domain, answers the order's http-01 challenge from its own server at -http
// (the model fetches the key authorization from there, as a CA would), finalizes with a CSR for a fresh key of the
// -certificate set whose subject is empty and whose subjectAltName names the domain, and saves the chain the order
// gives. Then it changes the account's key to a new one of the same set (RFC 8555 section 7.3.5) and revokes the
// certificate with the account (section 7.6), with the reason -reason, twice. It writes DIR/chain.pem and DIR/result.json,
// each step's outcome and, for a refusal, the problem type, and exits 0 whatever the server answered: the test that
// runs it reads the result.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"

	"github.com/eggsampler/acme/v3"
)

type step struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Problem string `json:"problem,omitempty"`
}

type result struct {
	Register  step `json:"register"`
	Order     step `json:"order"`
	Challenge step `json:"challenge"`
	Finalize  step `json:"finalize"`
	Fetch     step `json:"fetch"`
	Rollover  step `json:"rollover"`
	Revoke    step `json:"revoke"`
	Again     step `json:"again"`
	// How many certificates the order's certificate URL gave.
	Chain int `json:"chain"`
}

func outcome(err error) step {
	if err == nil {
		return step{OK: true}
	}
	s := step{Error: err.Error()}
	var p acme.Problem
	if errors.As(err, &p) {
		s.Problem = p.Type
	}
	return s
}

func newKey(kind string) (crypto.Signer, error) {
	switch kind {
	case "ML-DSA-44":
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case "ML-DSA-65":
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case "ML-DSA-87":
		return mldsa.GenerateKey(mldsa.MLDSA87())
	case "ES256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	return nil, fmt.Errorf("unknown key type %q", kind)
}

func main() {
	directory := flag.String("directory", "", "the ACME directory URL")
	caFile := flag.String("ca", "", "a PEM file with the certificate to trust for the directory's HTTPS")
	accountType := flag.String("account", "ML-DSA-44", "the account key: ML-DSA-44, ML-DSA-65, ML-DSA-87 or ES256")
	certType := flag.String("certificate", "ML-DSA-44", "the certificate key: ML-DSA-44, ML-DSA-65 or ML-DSA-87")
	domain := flag.String("domain", "lab.example", "the dns identifier to order")
	httpAddr := flag.String("http", "", "where to serve the http-01 key authorizations, host:port")
	out := flag.String("out", "", "the directory for chain.pem and result.json")
	reason := flag.Int("reason", 0, "the revocation reason code sent")
	flag.Parse()
	if *directory == "" || *caFile == "" || *httpAddr == "" || *out == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*directory, *caFile, *accountType, *certType, *domain, *httpAddr, *out, *reason); err != nil {
		fmt.Fprintln(os.Stderr, "eggsampler-acme:", err)
		os.Exit(1)
	}
}

func run(directory, caFile, accountType, certType, domain, httpAddr, out string, reason int) error {
	pemBytes, err := os.ReadFile(caFile)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return fmt.Errorf("no certificate in %s", caFile)
	}
	client, err := acme.NewClient(directory, acme.WithRootCerts(pool))
	if err != nil {
		return fmt.Errorf("the directory: %w", err)
	}

	// The http-01 server: each token's key authorization, at /.well-known/acme-challenge/<token> (RFC 8555 section 8.3).
	var mu sync.Mutex
	answers := map[string]string{}
	ln, err := net.Listen("tcp", httpAddr)
	if err != nil {
		return err
	}
	defer ln.Close()
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ka, ok := answers[filepath.Base(r.URL.Path)]
		mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte(ka))
	}))

	var res result
	write := func() error {
		b, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(out, "result.json"), append(b, '\n'), 0o644)
	}

	accountKey, err := newKey(accountType)
	if err != nil {
		return err
	}
	account, err := client.NewAccount(accountKey, false, true)
	if res.Register = outcome(err); err != nil {
		return write()
	}
	order, err := client.NewOrder(account, []acme.Identifier{{Type: "dns", Value: domain}})
	if res.Order = outcome(err); err != nil {
		return write()
	}
	for _, authURL := range order.Authorizations {
		auth, err := client.FetchAuthorization(account, authURL)
		if err == nil {
			chal, ok := auth.ChallengeMap[acme.ChallengeTypeHTTP01]
			if !ok {
				err = errors.New("the authorization offers no http-01 challenge")
			} else {
				mu.Lock()
				answers[chal.Token] = chal.KeyAuthorization
				mu.Unlock()
				_, err = client.UpdateChallenge(account, chal)
			}
		}
		if res.Challenge = outcome(err); err != nil {
			return write()
		}
	}

	certKey, err := newKey(certType)
	if err != nil {
		return err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{domain}}, certKey)
	if err != nil {
		return fmt.Errorf("the CSR: %w", err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return fmt.Errorf("the CSR: %w", err)
	}
	order, err = client.FinalizeOrder(account, order, csr)
	if res.Finalize = outcome(err); err != nil {
		return write()
	}
	certs, err := client.FetchCertificates(account, order.Certificate)
	if res.Fetch = outcome(err); err != nil {
		return write()
	}
	var chain []byte
	for _, c := range certs {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	res.Chain = len(certs)
	if err := os.WriteFile(filepath.Join(out, "chain.pem"), chain, 0o644); err != nil {
		return err
	}

	newAccountKey, err := newKey(accountType)
	if err != nil {
		return err
	}
	account, err = client.AccountKeyChange(account, newAccountKey)
	if res.Rollover = outcome(err); err != nil {
		return write()
	}
	err = client.RevokeCertificate(account, certs[0], account.PrivateKey, reason)
	if res.Revoke = outcome(err); err != nil {
		return write()
	}
	err = client.RevokeCertificate(account, certs[0], account.PrivateKey, reason)
	res.Again = outcome(err)
	return write()
}
