// The checker of VERIFICATION_CHECKLIST row 4.4h.90 (CI-only): cert-manager v1.22.0 (Apache-2.0; its ML-DSA private
// keys are alpha, behind the MLDSAPrivateKeys feature gate, cert-manager/cert-manager#9469). This
// program drives cert-manager's public package pkg/util/pki through the steps its controllers take for a Certificate whose
// spec.privateKey.algorithm is MLDSA, and writes what they make as the Secret cert-manager would write; /ca's checks then
// read it (src/lib/pki/certManagerInterop.test.ts).
//
//	cert-manager-mldsa OUT [CA_EXPORT]
//
// OUT gets one directory per Certificate (tls.key, tls.crt and ca.crt as the Secret holds them, and request.pem, the
// CertificateRequest's spec.request), cases.tsv naming them root first, and refused.tsv, what cert-manager refused to
// make. With CA_EXPORT, the enterprise-pki/ directory src/lib/pki/enterprisePkiExport.test.ts writes, cert-manager also
// reads /ca's eleven ML-DSA hierarchies -- each request as its CA issuer's first step reads one, each hierarchy's
// certificates as SignCSRTemplate assembles a chain -- and each verdict is compared with /ca's labels, a FAIL line printed
// for each that differs; its CA issuer signs /ca's good end entity's request with the ML-DSA-65 CA made here
// (OUT/reverse); and it reads the key of /ca's OCSP delegate (ocsp/, src/lib/pki/ocspExport.test.ts), RFC 9881's seed
// form, as a CA issuer's Secret would hold a key brought from elsewhere.
//
// The steps, each at the line of cert-manager v1.22.0 that takes it (each of these files is the same as at
// v1.22.0-beta.0, which this program was written against; between the two, pkg/util/pki changed only in
// certificatetemplate.go, which takes back beta.0's refusal of a request with an extended key usage cert-manager has no
// name for, cert-manager/cert-manager#9745, and what this program prints is the same at both):
//
//	key manager      pkg/controller/certificates/keymanager/keymanager_controller.go:299 GeneratePrivateKeyForCertificate,
//	                 :391 EncodePrivateKey(pk, PKCS8), the next private key's Secret
//	request manager  pkg/controller/certificates/requestmanager/requestmanager_controller.go:392 GenerateCSR with the
//	                 options the default feature gates give, :405 EncodeCSR, the CertificateRequest's spec at :426
//	SelfSigned       pkg/controller/certificaterequests/selfsigned/selfsigned.go:137 the key from its Secret
//	                 (pkg/util/kube/pki.go:64 DecodePrivateKeyBytes), :166 CertificateTemplateFromCertificateRequest,
//	                 :186 PublicKeyForPrivateKey, :194 PublicKeysEqual, :217 SignCertificate(template, template, ...)
//	CA               pkg/controller/certificaterequests/ca/ca.go:85 the CA's Secret (pkg/util/kube/pki.go:94
//	                 SecretTLSKeyPairAndCA), :111 CertificateTemplateFromCertificateRequest, :132 SignCSRTemplate
//	issuing          pkg/controller/certificates/issuing/issuing_controller.go:281 PublicKeyMatchesCSR, :386
//	                 PublicKeysEqual, :480 EncodePrivateKey(pk, spec.privateKey.encoding), the Certificate's Secret
//
// The MLDSAPrivateKeys gate is checked by the controllers (keymanager_controller.go:294, selfsigned.go:208,
// ca.go:119), not by pkg/util/pki, which is all this program calls: it takes the gate as enabled. The webhook's
// checks (internal/apis/certmanager/validation) cannot be called from outside cert-manager and are not made here.
// Nothing here talks to a cluster.
package main

import (
	"bufio"
	"bytes"
	"crypto"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	apiutil "github.com/cert-manager/cert-manager/pkg/api/util"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/cert-manager/cert-manager/pkg/util/pki"
)

// secret is what the issuing controller writes for a Certificate.
type secret struct{ key, crt, ca []byte }

// pending is a Certificate between the request manager and its issuer.
type pending struct {
	crt    *cmapi.Certificate
	key    crypto.Signer
	keyPEM []byte // the next private key's Secret
	cr     *cmapi.CertificateRequest
}

// spec is one Certificate: issuer "" is the SelfSigned issuer, any other the CA issuer reading that Certificate's Secret.
type spec struct {
	name, issuer string
	alg          cmapi.PrivateKeyAlgorithm
	size         int
	isCA         bool
	duration     time.Duration // 0: unset, cert-manager's default (90 days)
	usages       []cmapi.KeyUsage
	sigAlg       cmapi.SignatureAlgorithm
}

func (s spec) certificate() *cmapi.Certificate {
	c := &cmapi.Certificate{}
	c.Name = s.name
	c.Spec = cmapi.CertificateSpec{
		SecretName: s.name, IsCA: s.isCA, Usages: s.usages, SignatureAlgorithm: s.sigAlg,
		CommonName: "cert-manager " + s.name + " (test)",
		PrivateKey: &cmapi.CertificatePrivateKey{Algorithm: s.alg, Size: s.size},
	}
	if !s.isCA {
		c.Spec.DNSNames = []string{s.name + ".example"}
	}
	if s.duration != 0 {
		c.Spec.Duration = &metav1.Duration{Duration: s.duration}
	}
	return c
}

// request is the key manager's and the request manager's part.
func request(crt *cmapi.Certificate) (*pending, error) {
	pk, err := pki.GeneratePrivateKeyForCertificate(crt)
	if err != nil {
		return nil, fmt.Errorf("GeneratePrivateKeyForCertificate: %w", err)
	}
	keyPEM, err := pki.EncodePrivateKey(pk, cmapi.PKCS8)
	if err != nil {
		return nil, fmt.Errorf("EncodePrivateKey: %w", err)
	}
	// As requestmanager_controller.go:392 sets them with the default gates: LiteralCertificateSubject, NameConstraints
	// and OtherNames on (beta), UseCertificateRequestBasicConstraints off (alpha).
	csr, err := pki.GenerateCSR(crt, pki.WithPublicKey(pk.Public()), pki.WithUseLiteralSubject(true),
		pki.WithEncodeBasicConstraintsInRequest(false), pki.WithNameConstraints(true), pki.WithOtherNames(true))
	if err != nil {
		return nil, fmt.Errorf("GenerateCSR: %w", err)
	}
	der, err := pki.EncodeCSR(csr, pk)
	if err != nil {
		return nil, fmt.Errorf("EncodeCSR: %w", err)
	}
	cr := &cmapi.CertificateRequest{Spec: cmapi.CertificateRequestSpec{
		Duration: crt.Spec.Duration, IssuerRef: crt.Spec.IssuerRef, IsCA: crt.Spec.IsCA, Usages: crt.Spec.Usages,
		Request: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}),
	}}
	return &pending{crt: crt, key: pk, keyPEM: keyPEM, cr: cr}, nil
}

// response is what an issuer answers: the certificate (a chain, from the CA issuer) and the CA.
type response struct{ certificate, ca []byte }

// selfSigned signs as selfsigned.go's Sign does.
func selfSigned(p *pending) (response, error) {
	privatekey, err := pki.DecodePrivateKeyBytes(p.keyPEM)
	if err != nil {
		return response{}, fmt.Errorf("DecodePrivateKeyBytes: %w", err)
	}
	template, err := pki.CertificateTemplateFromCertificateRequest(p.cr)
	if err != nil {
		return response{}, fmt.Errorf("CertificateTemplateFromCertificateRequest: %w", err)
	}
	template.CRLDistributionPoints = nil // the Issuer's spec.selfSigned.crlDistributionPoints, unset here
	publickey, err := pki.PublicKeyForPrivateKey(privatekey)
	if err != nil {
		return response{}, fmt.Errorf("PublicKeyForPrivateKey: %w", err)
	}
	if ok, err := pki.PublicKeysEqual(publickey, template.PublicKey); err != nil || !ok {
		return response{}, errors.New("CSR not signed by referenced private key")
	}
	certPEM, _, err := pki.SignCertificate(template, template, publickey, privatekey)
	if err != nil {
		return response{}, fmt.Errorf("SignCertificate: %w", err)
	}
	return response{certificate: certPEM, ca: certPEM}, nil
}

// caIssuer signs as ca.go's Sign does, with the key pair and CA of the Secret ca.
func caIssuer(cr *cmapi.CertificateRequest, ca secret) (response, error) {
	// kube.SecretTLSKeyPairAndCA: tls.key, tls.crt's chain, and ca.crt after it.
	caKey, err := pki.DecodePrivateKeyBytes(ca.key)
	if err != nil {
		return response{}, fmt.Errorf("DecodePrivateKeyBytes: %w", err)
	}
	caCerts, err := pki.DecodeX509CertificateChainBytes(ca.crt)
	if err != nil {
		return response{}, fmt.Errorf("DecodeX509CertificateChainBytes: %w", err)
	}
	// pkg/issuer/ca/setup.go:72: an Issuer whose certificate is not a CA is not Ready, and its requests wait.
	if !caCerts[0].IsCA {
		return response{}, errors.New("the CA issuer's certificate is not a CA")
	}
	if len(ca.ca) > 0 {
		c, err := pki.DecodeX509CertificateBytes(ca.ca)
		if err != nil {
			return response{}, fmt.Errorf("DecodeX509CertificateBytes: %w", err)
		}
		caCerts = append(caCerts, c)
	}
	template, err := pki.CertificateTemplateFromCertificateRequest(cr)
	if err != nil {
		return response{}, fmt.Errorf("CertificateTemplateFromCertificateRequest: %w", err)
	}
	// ca.go:128-130: the Issuer's CRL distribution points, OCSP servers and issuing certificate URLs, unset here.
	bundle, err := pki.SignCSRTemplate(caCerts, caKey, template)
	if err != nil {
		return response{}, fmt.Errorf("SignCSRTemplate: %w", err)
	}
	return response{certificate: bundle.ChainPEM, ca: bundle.CAPEM}, nil
}

// issue is the issuing controller's part: its two key checks, and the Secret.
func issue(p *pending, r response) (secret, error) {
	csr, err := pki.DecodeX509CertificateRequestBytes(p.cr.Spec.Request)
	if err != nil {
		return secret{}, err
	}
	if ok, err := pki.PublicKeyMatchesCSR(p.key.Public(), csr); err != nil || !ok {
		return secret{}, fmt.Errorf("the key does not match the CSR (%v)", err)
	}
	cert, err := pki.DecodeX509CertificateBytes(r.certificate)
	if err != nil {
		return secret{}, err
	}
	if ok, err := pki.PublicKeysEqual(cert.PublicKey, csr.PublicKey); err != nil || !ok {
		return secret{}, fmt.Errorf("the certificate's key is not the CSR's (%v)", err)
	}
	keyPEM, err := pki.EncodePrivateKey(p.key, p.crt.Spec.PrivateKey.Encoding)
	if err != nil {
		return secret{}, err
	}
	return secret{key: keyPEM, crt: r.certificate, ca: r.ca}, nil
}

func write(dir string, files map[string][]byte) {
	must(os.MkdirAll(dir, 0o755))
	for name, b := range files {
		mode := os.FileMode(0o644)
		if name == "tls.key" {
			mode = 0o600
		}
		must(os.WriteFile(filepath.Join(dir, name), b, mode))
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

const mlDSA = cmapi.MLDSAKeyAlgorithm

// made lists the Certificates, each after its issuer.
var made = []spec{
	{name: "mldsa44-root", alg: mlDSA, size: 44, isCA: true, duration: 8760 * time.Hour},
	{name: "mldsa44-ee", issuer: "mldsa44-root", alg: mlDSA, size: 44},
	{name: "mldsa65-root", alg: mlDSA, size: 65, isCA: true, duration: 8760 * time.Hour},
	{name: "mldsa65-ee", issuer: "mldsa65-root", alg: mlDSA, size: 65},
	{name: "mldsa87-root", alg: mlDSA, size: 87, isCA: true, duration: 8760 * time.Hour},
	{name: "mldsa87-ee", issuer: "mldsa87-root", alg: mlDSA, size: 87},
	// /ca's shape and validity days (365, 270, 180, 30); cert-manager writes no pathLenConstraint.
	{name: "shape-0-root", alg: mlDSA, size: 87, isCA: true, duration: 365 * 24 * time.Hour},
	{name: "shape-1-intermediate", issuer: "shape-0-root", alg: mlDSA, size: 65, isCA: true, duration: 270 * 24 * time.Hour},
	{name: "shape-2-issuing", issuer: "shape-1-intermediate", alg: mlDSA, size: 65, isCA: true, duration: 180 * 24 * time.Hour},
	{name: "shape-3-end-entity", issuer: "shape-2-issuing", alg: mlDSA, size: 44, duration: 30 * 24 * time.Hour},
	// Mixed chains, which the design allows for a staged migration (ECDSA's default size: P-384 in this version).
	{name: "mixed-ecdsa-root", alg: cmapi.ECDSAKeyAlgorithm, isCA: true, duration: 8760 * time.Hour},
	{name: "mixed-ecdsa-root-mldsa65-ee", issuer: "mixed-ecdsa-root", alg: mlDSA, size: 65},
	{name: "mixed-mldsa65-root", alg: mlDSA, size: 65, isCA: true, duration: 8760 * time.Hour},
	{name: "mixed-mldsa65-root-ecdsa-ee", issuer: "mixed-mldsa65-root", alg: cmapi.ECDSAKeyAlgorithm},
	// A CA of a day, and an end entity of the default 90 days under it: the CA issuer does not cut it to its CA's.
	{name: "outlives-root", alg: mlDSA, size: 65, isCA: true, duration: 24 * time.Hour},
	{name: "outlives-ee", issuer: "outlives-root", alg: mlDSA, size: 65},
}

// refused lists Certificates cert-manager must refuse, and where.
var refused = []spec{
	{name: "key-encipherment", issuer: "mldsa65-root", alg: mlDSA, size: 65,
		usages: []cmapi.KeyUsage{cmapi.UsageDigitalSignature, cmapi.UsageKeyEncipherment}},
	{name: "signature-algorithm", issuer: "mldsa65-root", alg: mlDSA, size: 65, sigAlg: cmapi.SHA256WithRSA},
	{name: "size-128", issuer: "mldsa65-root", alg: mlDSA, size: 128},
}

// goVersion is the toolchain's version, its first field alone: Red Hat's Go adds its own build after a space.
func goVersion() string {
	return strings.Fields(runtime.Version())[0]
}

func certManagerVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == "github.com/cert-manager/cert-manager" {
				return d.Version
			}
		}
	}
	return "(unknown)"
}

func main() {
	if len(os.Args) < 2 || len(os.Args) > 3 {
		fmt.Fprintln(os.Stderr, "usage: cert-manager-mldsa OUT [CA_EXPORT]")
		os.Exit(2)
	}
	out := os.Args[1]
	must(os.MkdirAll(out, 0o755))
	version := certManagerVersion()

	secrets := map[string]secret{}
	var cases strings.Builder
	for _, s := range made {
		p, err := request(s.certificate())
		must(err)
		var r response
		if s.issuer == "" {
			r, err = selfSigned(p)
		} else {
			r, err = caIssuer(p.cr, secrets[s.issuer])
		}
		if err != nil {
			must(fmt.Errorf("%s: %w", s.name, err))
		}
		sec, err := issue(p, r)
		must(err)
		secrets[s.name] = sec
		write(filepath.Join(out, s.name), map[string][]byte{"tls.key": sec.key, "tls.crt": sec.crt, "ca.crt": sec.ca, "request.pem": p.cr.Spec.Request})
		issuer := s.issuer
		if issuer == "" {
			issuer = "-"
		}
		fmt.Fprintf(&cases, "%s\t%s\t%s\t%d\t%t\n", s.name, issuer, s.alg, s.size, s.isCA)
	}
	must(os.WriteFile(filepath.Join(out, "cases.tsv"), []byte(cases.String()), 0o644))

	var refusals strings.Builder
	for _, s := range refused {
		step, msg := "made", ""
		p, err := request(s.certificate())
		if err != nil {
			step, msg = "request manager", err.Error()
		} else if _, err = caIssuer(p.cr, secrets[s.issuer]); err != nil {
			step, msg = "CA issuer", err.Error()
		}
		fmt.Fprintf(&refusals, "%s\t%s\t%s\n", s.name, step, msg)
		if step == "made" {
			fmt.Printf("FAIL %s: cert-manager made it\n", s.name)
			defer os.Exit(1)
		}
	}
	must(os.WriteFile(filepath.Join(out, "refused.tsv"), []byte(refusals.String()), 0o644))
	fmt.Printf("cert-manager %s's pkg/util/pki (%s) made %d certificates as its SelfSigned and CA issuers do: an ML-DSA-44, -65 and -87 CA "+
		"with an end entity each, a hierarchy of /ca's shape (ML-DSA-87, -65, -65, -44), two mixed chains with ECDSA and an end entity "+
		"outliving its CA; it refused %d Certificates\n", version, goVersion(), len(made), len(refused))

	if len(os.Args) == 3 {
		if fails := reverse(os.Args[2], filepath.Join(out, "reverse"), secrets["mldsa65-root"], version); fails > 0 {
			os.Exit(1)
		}
	}
}

// The tiers of /ca's hierarchies, as enterprisePkiExport.test.ts names its files.
var tiers = []string{"root", "intermediate", "issuing", "end-entity"}

// reverse has cert-manager read /ca's ML-DSA hierarchies, prints a FAIL line for each verdict that is not what /ca's
// labels (enterprise-pki/cases.tsv) lead to, and returns their number. A request is refused only for a changed
// signature; a chain, as SignCSRTemplate assembles one (ParseSingleCertificateChain: each certificate verified from the
// one above it with Go's CheckSignatureFrom, which asks the issuer for cA and, with keyUsage, keyCertSign; no validity,
// path length or revocation), only for a CA without cA or without keyCertSign.
func reverse(export, out string, ca secret, version string) int {
	must(os.MkdirAll(out, 0o755))
	f, err := os.Open(filepath.Join(export, "cases.tsv"))
	must(err)
	defer f.Close()
	var reqs, chains strings.Builder
	fails, hierarchies, requests, requestsOK, chainsOK := 0, 0, 0, 0, 0
	var refusedRequests, refusedChains []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		col := strings.Split(sc.Text(), "\t")
		if len(col) < 5 || col[4] != "ML-DSA-87,ML-DSA-65,ML-DSA-65,ML-DSA-44" {
			continue
		}
		label, broken := col[0], col[1]
		hierarchies++
		var bundle []byte
		var present [][]byte // the DER of the certificates /ca issued, root first
		for i, tier := range tiers {
			stem := filepath.Join(export, "hierarchies", fmt.Sprintf("%s-%d-%s", label, i, tier))
			if b, err := os.ReadFile(stem + ".pem"); err == nil {
				block, _ := pem.Decode(b)
				if block == nil {
					must(fmt.Errorf("%s.pem: no PEM block", stem))
				}
				bundle = append(bundle, b...)
				present = append(present, block.Bytes)
			}
			if i == 0 {
				continue
			}
			reqPEM, err := os.ReadFile(stem + "-request.pem")
			must(err)
			requests++
			cr := &cmapi.CertificateRequest{Spec: cmapi.CertificateRequestSpec{Request: reqPEM, IsCA: i < 3}}
			template, err := pki.CertificateTemplateFromCertificateRequest(cr)
			verdict := ""
			if err != nil {
				verdict = "refused: " + err.Error()
				refusedRequests = append(refusedRequests, label+" "+tier)
			} else {
				requestsOK++
				verdict = fmt.Sprintf("ok: %v", apiutil.KeyUsageStrings(template.KeyUsage))
			}
			fmt.Fprintf(&reqs, "%s\t%s\t%s\n", label, tier, verdict)
			if want := !(broken == "request-signature" && tier == "end-entity"); (err == nil) != want {
				fmt.Printf("FAIL %s %s request: /ca labels it %s, cert-manager says %s\n", label, tier, map[bool]string{true: "good", false: "broken"}[want], verdict)
				fails++
			}
		}
		bundlePEM, err := pki.ParseSingleCertificateChainPEM(bundle)
		verdict := ""
		if err != nil {
			verdict = "refused: " + err.Error()
			refusedChains = append(refusedChains, label)
		} else {
			// The CA must be the root and the chain the others, from the last up.
			caCerts, err1 := pki.DecodeX509CertificateChainBytes(bundlePEM.CAPEM)
			chain, err2 := pki.DecodeX509CertificateChainBytes(bundlePEM.ChainPEM)
			ordered := err1 == nil && err2 == nil && len(caCerts) == 1 && bytes.Equal(caCerts[0].Raw, present[0]) && len(chain) == len(present)-1
			for j := 0; ordered && j < len(chain); j++ {
				ordered = bytes.Equal(chain[j].Raw, present[len(present)-1-j])
			}
			if ordered {
				chainsOK++
				verdict = fmt.Sprintf("ok: %d certificates, the root as the CA", len(present))
			} else {
				verdict = "assembled, but not as the root as the CA and the others from the last up"
			}
		}
		fmt.Fprintf(&chains, "%s\t%s\n", label, verdict)
		if want := broken != "intermediate-not-ca" && broken != "no-cert-sign"; strings.HasPrefix(verdict, "ok") != want {
			fmt.Printf("FAIL %s chain: /ca labels it %s, cert-manager says %s\n", label, map[bool]string{true: "assembling", false: "refused"}[want], verdict)
			fails++
		}
	}
	must(sc.Err())
	must(os.WriteFile(filepath.Join(out, "requests.tsv"), []byte(reqs.String()), 0o644))
	must(os.WriteFile(filepath.Join(out, "chains.tsv"), []byte(chains.String()), 0o644))

	// The CA issuer signs /ca's good end entity's request with cert-manager's ML-DSA-65 CA.
	reqPEM, err := os.ReadFile(filepath.Join(export, "hierarchies", "ml-dsa-good-3-end-entity-request.pem"))
	must(err)
	r, err := caIssuer(&cmapi.CertificateRequest{Spec: cmapi.CertificateRequestSpec{Request: reqPEM}}, ca)
	if err != nil {
		fmt.Printf("FAIL the CA issuer refused /ca's end entity's request: %v\n", err)
		return fails + 1
	}
	write(filepath.Join(out, "ca-request-signed"), map[string][]byte{"tls.crt": r.certificate, "ca.crt": r.ca, "request.pem": reqPEM})

	// The key of /ca's OCSP delegate, ML-DSA-65 in RFC 9881's seed form (ocspExport.test.ts), as a CA issuer's Secret
	// would hold a key brought from elsewhere: DecodePrivateKeyBytes, and the key against its certificate.
	keyNote := ""
	if keyPEM, err := os.ReadFile(filepath.Join(export, "ocsp", "delegate.key")); err == nil {
		certPEM, err := os.ReadFile(filepath.Join(export, "ocsp", "delegate.pem"))
		must(err)
		key, err := pki.DecodePrivateKeyBytes(keyPEM)
		if err != nil {
			fmt.Printf("FAIL cert-manager does not read /ca's seed-form ML-DSA key: %v\n", err)
			return fails + 1
		}
		cert, err := pki.DecodeX509CertificateBytes(certPEM)
		must(err)
		if ok, err := pki.PublicKeyMatchesCertificate(key.Public(), cert); err != nil || !ok {
			fmt.Printf("FAIL /ca's seed-form ML-DSA key does not match its certificate for cert-manager (%v)\n", err)
			return fails + 1
		}
		keyNote = "; it reads /ca's seed-form ML-DSA-65 key, which matches its certificate"
	}
	fmt.Printf("cert-manager %s reads /ca's %d ML-DSA hierarchies: %d of %d requests make a CA issuer's template (refused: %s), "+
		"%d of %d chains assemble (refused: %s); its CA issuer signed /ca's end entity's request%s\n", version, hierarchies,
		requestsOK, requests, strings.Join(refusedRequests, ", "), chainsOK, hierarchies, strings.Join(refusedChains, ", "), keyNote)
	return fails
}
