// The checker of VERIFICATION_CHECKLIST row 4.4h.91 (CI-only): eggsampler/acme v3.9.0, the ACME client library with
// ML-DSA account keys (eggsampler/acme#34, through Go 1.27's crypto/mldsa), drives Let's Encrypt's Boulder at its release
// v0.20261207.0 (submodules/boulder), run by the CI job boulder from Boulder's own docker-compose.yml with its
// test/config-next configuration, and holds each answer to the outcome pinned below.
//
//	boulder-acme [-directory URL] [-challsrv URL] -out DIR [-mislabel]
//
// That release's WFE takes ML-DSA-44 JWS beside RS256 and ES256-512 and no other ML-DSA (letsencrypt/boulder#9205); its RA
// checks account keys with its own key policy (letsencrypt/boulder#9156), which test/config-next's ra.json sets to allow
// ML-DSA-44 and test/config's leaves at Let's Encrypt's CPS, RSA and ECDSA alone. Its profile mtcshortlived issues
// Merkle Tree certificates, for ML-DSA-44 keys only; its default profile takes no ML-DSA certificate key.
//
// Ten cases, each with fresh keys and a fresh random name under .com (Boulder's identifier policy refuses names under
// example, and its challenge test server answers every DNS query inside the compose networks, so nothing leaves them):
// two issuances with an ML-DSA-44 account, a Merkle Tree certificate under mtcshortlived by http-01 and an ECDSA
// certificate under the default profile by dns-01, the second followed by a key change and two revocations; then eight
// answers Boulder must refuse, each pinned with its problem type and HTTP status. Both challenges are answered by putting
// the key authorization into Boulder's challenge test server through its management API (-challsrv), as Boulder's own
// integration tests do: add-http01 serves it at the well-known path, set-txt answers the TXT query.
//
// It writes DIR/result.json (each case: its steps, outcome and expected outcome, the facts of each certificate it got),
// DIR/exchanges.jsonl (every HTTP exchange: method, path, status, the JWS alg and key type sent, and each problem
// document received in full) and DIR/<case>.pem for each chain or Merkle Tree certificate it fetched. It prints one
// PASS or FAIL line per case and a summary, and exits 1 if any outcome differs from the pinned one. -mislabel swaps the
// expectations of the first issuance and the first refusal, so a run that must fail can be shown failing: exactly two
// FAIL lines.
package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/eggsampler/acme/v3"
)

// idAlgMTCProof is the signature algorithm of a Merkle Tree certificate (draft-ietf-plants-merkle-tree-certs).
const idAlgMTCProof = "1.3.6.1.5.5.7.6.67"

type spec struct {
	name     string
	account  string // ML-DSA-44, ML-DSA-65, ML-DSA-87 or ES256
	profile  string // "" is Boulder's default profile
	chall    string // http-01 or dns-01
	certKey  string // ML-DSA-44, ML-DSA-65, ML-DSA-87 or ES256
	tamper   bool   // one byte of the new-account JWS signature changed
	rollTo   string // after issuance, change the account key to a new key of this set
	revoke   bool   // after issuance (and the key change), revoke with the account, twice
	expected string
}

// The cases and their pinned outcomes. An issuance reads "issued an MTC" for one certificate signed with
// id-alg-mtcProof, or "issued a chain of N"; a refusal reads "<step>: <problem type> <HTTP status>".
var cases = []spec{
	{name: "mldsa44-account-mtc-http01", account: "ML-DSA-44", profile: "mtcshortlived", chall: acme.ChallengeTypeHTTP01,
		certKey: "ML-DSA-44", expected: "issued an MTC"},
	{name: "mldsa44-account-default-dns01", account: "ML-DSA-44", chall: acme.ChallengeTypeDNS01, certKey: "ES256",
		rollTo: "ML-DSA-44", revoke: true,
		expected: "issued a chain of 2, rolled over, revoked; again: alreadyRevoked 400"},
	{name: "mldsa65-account", account: "ML-DSA-65", chall: acme.ChallengeTypeHTTP01, certKey: "ES256",
		expected: "register: badSignatureAlgorithm 400"},
	{name: "mldsa87-account", account: "ML-DSA-87", chall: acme.ChallengeTypeHTTP01, certKey: "ES256",
		expected: "register: badSignatureAlgorithm 400"},
	{name: "mldsa44-account-changed-signature-byte", account: "ML-DSA-44", chall: acme.ChallengeTypeHTTP01, certKey: "ES256",
		tamper: true, expected: "register: malformed 400"},
	{name: "mldsa44-key-default-profile", account: "ML-DSA-44", chall: acme.ChallengeTypeHTTP01, certKey: "ML-DSA-44",
		expected: "finalize: badCSR 400"},
	{name: "key-change-to-mldsa65", account: "ML-DSA-44", chall: acme.ChallengeTypeHTTP01, certKey: "ES256",
		rollTo: "ML-DSA-65", expected: "issued a chain of 2; rollover: badSignatureAlgorithm 400"},
	{name: "mldsa65-key-mtc-profile", account: "ML-DSA-44", profile: "mtcshortlived", chall: acme.ChallengeTypeHTTP01,
		certKey: "ML-DSA-65", expected: "finalize: badCSR 400"},
	{name: "mldsa87-key-mtc-profile", account: "ML-DSA-44", profile: "mtcshortlived", chall: acme.ChallengeTypeHTTP01,
		certKey: "ML-DSA-87", expected: "finalize: badCSR 400"},
	{name: "mtc-revocation", account: "ML-DSA-44", profile: "mtcshortlived", chall: acme.ChallengeTypeDNS01,
		certKey: "ML-DSA-44", rollTo: "ML-DSA-44", revoke: true,
		expected: "issued an MTC, rolled over; revoke: malformed 404"},
}

// ---- the HTTP recorder, and the one changed byte ----

type exchange struct {
	Case     string          `json:"case"`
	Method   string          `json:"method"`
	Path     string          `json:"path"`
	Status   int             `json:"status"`
	JWSAlg   string          `json:"jws_alg,omitempty"`
	JWKKty   string          `json:"jwk_kty,omitempty"`
	ByKid    bool            `json:"kid,omitempty"`
	Tampered bool            `json:"tampered,omitempty"`
	Problem  json.RawMessage `json:"problem,omitempty"`
	Millis   int64           `json:"ms"`
}

type recorder struct {
	mu        sync.Mutex
	base      http.RoundTripper
	current   string
	tamper    bool // change one signature byte of the next new-account request
	exchanges []exchange
}

func (r *recorder) set(caseName string, tamper bool) {
	r.mu.Lock()
	r.current, r.tamper = caseName, tamper
	r.mu.Unlock()
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	caseName, tamper := r.current, r.tamper
	r.mu.Unlock()
	ex := exchange{Case: caseName, Method: req.Method, Path: req.URL.Path}
	if req.Method == http.MethodPost && req.Body != nil {
		body, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return nil, err
		}
		var jws struct{ Protected, Payload, Signature string }
		if json.Unmarshal(body, &jws) == nil && jws.Protected != "" {
			if ph, err := base64.RawURLEncoding.DecodeString(jws.Protected); err == nil {
				var h struct {
					Alg string         `json:"alg"`
					Kid string         `json:"kid"`
					JWK map[string]any `json:"jwk"`
				}
				if json.Unmarshal(ph, &h) == nil {
					ex.JWSAlg, ex.ByKid = h.Alg, h.Kid != ""
					if h.JWK != nil {
						ex.JWKKty, _ = h.JWK["kty"].(string)
					}
				}
			}
			if tamper && strings.HasSuffix(req.URL.Path, "/new-acct") {
				if sig, err := base64.RawURLEncoding.DecodeString(jws.Signature); err == nil && len(sig) > 0 {
					sig[len(sig)/2] ^= 0x01
					body, _ = json.Marshal(map[string]string{"protected": jws.Protected, "payload": jws.Payload,
						"signature": base64.RawURLEncoding.EncodeToString(sig)})
					ex.Tampered = true
					r.mu.Lock()
					r.tamper = false
					r.mu.Unlock()
				}
			}
		}
		req = req.Clone(req.Context())
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	}
	start := time.Now()
	resp, err := r.base.RoundTrip(req)
	ex.Millis = time.Since(start).Milliseconds()
	if err != nil {
		r.add(ex)
		return nil, err
	}
	ex.Status = resp.StatusCode
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/problem+json") {
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		var compact bytes.Buffer
		if json.Compact(&compact, body) == nil {
			ex.Problem = json.RawMessage(compact.Bytes())
		} else {
			ex.Problem, _ = json.Marshal(string(body))
		}
		resp.Body = io.NopCloser(bytes.NewReader(body))
	}
	r.add(ex)
	return resp, nil
}

func (r *recorder) add(ex exchange) {
	r.mu.Lock()
	r.exchanges = append(r.exchanges, ex)
	r.mu.Unlock()
}

// ---- Boulder's challenge test server, through its management API ----

type challSrv struct{ base string }

func (s challSrv) post(path string, body map[string]string) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	u, err := url.JoinPath(s.base, path)
	if err != nil {
		return err
	}
	resp, err := http.Post(u, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the challenge test server's %s answered %d", path, resp.StatusCode)
	}
	return nil
}

// ---- one case ----

type step struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Problem string `json:"problem,omitempty"`
	Status  int    `json:"status,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Error   string `json:"error,omitempty"`
	Millis  int64  `json:"ms"`
}

type certFacts struct {
	Issuer       string   `json:"issuer"`
	DNSNames     []string `json:"dns_names"`
	Serial       string   `json:"serial"`
	SigAlgOID    string   `json:"signature_algorithm_oid"`
	SPKIOID      string   `json:"spki_oid"`
	NotBefore    string   `json:"not_before"`
	NotAfter     string   `json:"not_after"`
	DERLength    int      `json:"der_length"`
	SHA256Prefix string   `json:"sha256_prefix"`
}

type caseResult struct {
	Name     string      `json:"name"`
	Account  string      `json:"account_key"`
	Profile  string      `json:"profile,omitempty"`
	Chall    string      `json:"challenge"`
	CertKey  string      `json:"certificate_key"`
	Domain   string      `json:"domain,omitempty"`
	Steps    []step      `json:"steps"`
	Outcome  string      `json:"outcome"`
	Expected string      `json:"expected"`
	Pass     bool        `json:"pass"`
	Chain    []certFacts `json:"chain,omitempty"`
	Millis   int64       `json:"ms"`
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

func randomDomain() (string, error) {
	var b [5]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]) + ".com", nil
}

func (s *step) done(err error, start time.Time) {
	s.Millis = time.Since(start).Milliseconds()
	if err == nil {
		s.OK = true
		return
	}
	s.Error = err.Error()
	var p acme.Problem
	if errors.As(err, &p) {
		s.Problem, s.Status, s.Detail = p.Type, p.Status, p.Detail
	}
}

// refusal is how a failed step reads in an outcome: "<step>: <problem type> <status>".
func (s step) refusal() string {
	if s.Problem == "" {
		return s.Name + ": " + s.Error
	}
	return fmt.Sprintf("%s: %s %d", s.Name, strings.TrimPrefix(s.Problem, "urn:ietf:params:acme:error:"), s.Status)
}

// sigAlgOID is a certificate's outer signatureAlgorithm, whatever Go's x509 makes of it.
func sigAlgOID(der []byte) string {
	var c struct {
		TBS    asn1.RawValue
		SigAlg pkix.AlgorithmIdentifier
		Sig    asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &c); err != nil {
		return ""
	}
	return c.SigAlg.Algorithm.String()
}

func facts(c *x509.Certificate) certFacts {
	var spki struct {
		Alg pkix.AlgorithmIdentifier
		Key asn1.BitString
	}
	spkiOID := ""
	if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err == nil {
		spkiOID = spki.Alg.Algorithm.String()
	}
	sum := sha256.Sum256(c.Raw)
	return certFacts{Issuer: c.Issuer.String(), DNSNames: c.DNSNames, Serial: c.SerialNumber.Text(16),
		SigAlgOID: sigAlgOID(c.Raw), SPKIOID: spkiOID, NotBefore: c.NotBefore.UTC().Format(time.RFC3339),
		NotAfter: c.NotAfter.UTC().Format(time.RFC3339), DERLength: len(c.Raw), SHA256Prefix: hex.EncodeToString(sum[:8])}
}

// issued says what the certificate URL gave: one certificate signed with id-alg-mtcProof is an MTC, anything else a
// chain; a first certificate that does not hold the key the request asked for, or does not name the domain, is said so.
func issued(certs []*x509.Certificate, key crypto.Signer, domain string) string {
	if len(certs) == 0 {
		return "issued nothing"
	}
	what := fmt.Sprintf("issued a chain of %d", len(certs))
	if len(certs) == 1 && sigAlgOID(certs[0].Raw) == idAlgMTCProof {
		what = "issued an MTC"
	}
	pub, ok := certs[0].PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(key.Public()) {
		what += " for another key"
	}
	if len(certs[0].DNSNames) != 1 || certs[0].DNSNames[0] != domain {
		what += " for other names"
	}
	return what
}

func run(directory string, cs challSrv, rec *recorder, sp spec, out string) caseResult {
	res := caseResult{Name: sp.name, Account: sp.account, Profile: sp.profile, Chall: sp.chall, CertKey: sp.certKey,
		Expected: sp.expected}
	rec.set(sp.name, sp.tamper)
	defer rec.set("", false)
	stop := func(s step, before string) caseResult {
		res.Steps = append(res.Steps, s)
		res.Outcome = s.refusal()
		if before != "" {
			res.Outcome = before + "; " + res.Outcome
		}
		return res
	}

	client, err := acme.NewClient(directory, acme.WithHTTPClient(&http.Client{Transport: rec, Timeout: 60 * time.Second}))
	if err != nil {
		return stop(step{Name: "directory", Error: err.Error()}, "")
	}
	client.PollTimeout = 90 * time.Second
	client.PollInterval = 250 * time.Millisecond

	accountKey, err := newKey(sp.account)
	if err != nil {
		return stop(step{Name: "account key", Error: err.Error()}, "")
	}
	st, t := step{Name: "register"}, time.Now()
	account, err := client.NewAccount(accountKey, false, true)
	if st.done(err, t); err != nil {
		return stop(st, "")
	}
	res.Steps = append(res.Steps, st)

	if res.Domain, err = randomDomain(); err != nil {
		return stop(step{Name: "name", Error: err.Error()}, "")
	}
	st, t = step{Name: "order"}, time.Now()
	order, err := client.NewOrderExtension(account, []acme.Identifier{{Type: "dns", Value: res.Domain}},
		acme.OrderExtension{Profile: sp.profile})
	if st.done(err, t); err != nil {
		return stop(st, "")
	}
	res.Steps = append(res.Steps, st)

	for _, authURL := range order.Authorizations {
		st, t = step{Name: "challenge"}, time.Now()
		auth, err := client.FetchAuthorization(account, authURL)
		if err == nil {
			chal, ok := auth.ChallengeMap[sp.chall]
			switch {
			case !ok:
				err = fmt.Errorf("the authorization offers no %s challenge", sp.chall)
			case sp.chall == acme.ChallengeTypeHTTP01:
				if err = cs.post("add-http01", map[string]string{"token": chal.Token, "content": chal.KeyAuthorization}); err == nil {
					_, err = client.UpdateChallenge(account, chal)
					_ = cs.post("del-http01", map[string]string{"token": chal.Token})
				}
			default:
				host := "_acme-challenge." + auth.Identifier.Value + "."
				if err = cs.post("set-txt", map[string]string{"host": host,
					"value": acme.EncodeDNS01KeyAuthorization(chal.KeyAuthorization)}); err == nil {
					_, err = client.UpdateChallenge(account, chal)
					_ = cs.post("clear-txt", map[string]string{"host": host})
				}
			}
		}
		if st.done(err, t); err != nil {
			return stop(st, "")
		}
		res.Steps = append(res.Steps, st)
	}

	certKey, err := newKey(sp.certKey)
	if err != nil {
		return stop(step{Name: "certificate key", Error: err.Error()}, "")
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{res.Domain}}, certKey)
	if err != nil {
		return stop(step{Name: "csr", Error: err.Error()}, "")
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return stop(step{Name: "csr", Error: err.Error()}, "")
	}
	st, t = step{Name: "finalize"}, time.Now()
	order, err = client.FinalizeOrder(account, order, csr)
	if st.done(err, t); err != nil {
		return stop(st, "")
	}
	res.Steps = append(res.Steps, st)

	st, t = step{Name: "fetch"}, time.Now()
	certs, err := client.FetchCertificates(account, order.Certificate)
	if st.done(err, t); err != nil {
		return stop(st, "")
	}
	res.Steps = append(res.Steps, st)
	var chain []byte
	for _, c := range certs {
		res.Chain = append(res.Chain, facts(c))
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	if err := os.WriteFile(filepath.Join(out, sp.name+".pem"), chain, 0o644); err != nil {
		return stop(step{Name: "save", Error: err.Error()}, "")
	}
	res.Outcome = issued(certs, certKey, res.Domain)

	if sp.rollTo != "" {
		newAccountKey, err := newKey(sp.rollTo)
		if err != nil {
			return stop(step{Name: "rollover key", Error: err.Error()}, res.Outcome)
		}
		st, t = step{Name: "rollover"}, time.Now()
		account, err = client.AccountKeyChange(account, newAccountKey)
		if st.done(err, t); err != nil {
			return stop(st, res.Outcome)
		}
		res.Steps = append(res.Steps, st)
		res.Outcome += ", rolled over"
	}
	if sp.revoke {
		// Reason 4, superseded: a reason a subscriber may give for its own certificate.
		st, t = step{Name: "revoke"}, time.Now()
		err = client.RevokeCertificate(account, certs[0], account.PrivateKey, 4)
		if st.done(err, t); err != nil {
			return stop(st, res.Outcome)
		}
		res.Steps = append(res.Steps, st)
		res.Outcome += ", revoked"
		st, t = step{Name: "again"}, time.Now()
		err = client.RevokeCertificate(account, certs[0], account.PrivateKey, 4)
		if st.done(err, t); err != nil {
			return stop(st, res.Outcome)
		}
		res.Steps = append(res.Steps, st)
		res.Outcome += ", revoked again"
	}
	return res
}

func main() {
	directory := flag.String("directory", "http://localhost:4001/directory", "Boulder's ACME directory")
	challURL := flag.String("challsrv", "http://localhost:8055", "the management API of Boulder's challenge test server")
	out := flag.String("out", "", "the directory for result.json, exchanges.jsonl and the certificates")
	mislabel := flag.Bool("mislabel", false, "swap the expectations of the first issuance and the first refusal")
	flag.Parse()
	if *out == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "boulder-acme:", err)
		os.Exit(2)
	}
	list := append([]spec(nil), cases...)
	if *mislabel {
		first, refusal := -1, -1
		for i, sp := range list {
			if first < 0 && strings.HasPrefix(sp.expected, "issued") {
				first = i
			}
			if refusal < 0 && !strings.HasPrefix(sp.expected, "issued") {
				refusal = i
			}
		}
		list[first].expected, list[refusal].expected = list[refusal].expected, list[first].expected
	}

	rec := &recorder{base: http.DefaultTransport}
	cs := challSrv{base: *challURL}
	var results []caseResult
	differ := 0
	t0 := time.Now()
	for _, sp := range list {
		t := time.Now()
		r := run(*directory, cs, rec, sp, *out)
		r.Millis = time.Since(t).Milliseconds()
		r.Pass = r.Outcome == r.Expected
		verdict := "PASS"
		if !r.Pass {
			verdict = "FAIL"
			differ++
		}
		fmt.Printf("%s %s: %s (expected %s), %d ms\n", verdict, r.Name, r.Outcome, r.Expected, r.Millis)
		results = append(results, r)
	}
	total := time.Since(t0).Milliseconds()

	b, err := json.MarshalIndent(map[string]any{"directory": *directory, "total_ms": total, "cases": results}, "", "  ")
	if err == nil {
		err = os.WriteFile(filepath.Join(*out, "result.json"), append(b, '\n'), 0o644)
	}
	if err == nil {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		for _, ex := range rec.exchanges {
			if err = enc.Encode(ex); err != nil {
				break
			}
		}
		if err == nil {
			err = os.WriteFile(filepath.Join(*out, "exchanges.jsonl"), buf.Bytes(), 0o644)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "boulder-acme:", err)
		os.Exit(2)
	}
	fmt.Printf("%d cases, %d differ from the expected outcome, %d ms\n", len(results), differ, total)
	if differ > 0 {
		os.Exit(1)
	}
}
