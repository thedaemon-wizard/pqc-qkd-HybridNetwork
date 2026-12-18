// The certificate authority the CI job step-ca serves the page's ACME client from (VERIFICATION_CHECKLIST rows
// 4.4h.106 and 4.4h.107), made by step-ca's own initializer: the pki package of smallstep/certificates at the submodule's
// commit (submodules/step-ca, v0.31.0, which this module's go.mod points at with a replace), the code `step ca init` and
// `step-ca onboard` call, in the order `step-ca onboard` calls it. CI-only; nothing of it is shipped.
//
//	stepca -dir DIR -password-file FILE [-address 127.0.0.1:9443] [-key ML-DSA-65]
//
// DIR becomes the CA's STEPPATH and must not exist yet or be empty: a root and an intermediate CA whose keys are of the
// ML-DSA set -key names, each signed by the root's key (pki.WithSignatureAlgorithm, which 0.31.0 added and which takes
// ML-DSA when built with Go 1.27, whose crypto/mldsa it uses), their keys encrypted with the password; a ca.json for
// -address with step-ca's default JWK provisioner (admin) and, as `step ca init --acme` adds it, the ACME provisioner
// acme; and, as this repository's own addition to that configuration, a CRL generated on each revocation, which
// step-ca's CRL setting leaves off by default. The password is FILE's content with trailing white space removed, as
// step-ca's own --password-file reads it, and is never printed.
//
// Then it reads the two certificates back with Go's crypto/x509, checks the intermediate's signature under the root's
// key, and prints one line saying what it made, which the CI step pins, then DIR. Exit status 1 on any error.
package main

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"unicode"

	"github.com/smallstep/certificates/authority/config"
	"github.com/smallstep/certificates/cas/apiv1"
	"github.com/smallstep/certificates/pki"
	kmsapi "go.step.sm/crypto/kms/apiv1"
)

// The ML-DSA sets step-ca's key manager takes, by the names FIPS 204 and RFC 9881 give them.
var mlDsa = map[string]kmsapi.SignatureAlgorithm{
	"ML-DSA-44": kmsapi.MLDSA44,
	"ML-DSA-65": kmsapi.MLDSA65,
	"ML-DSA-87": kmsapi.MLDSA87,
}

func main() {
	dir := flag.String("dir", "", "the CA's STEPPATH, which must not exist yet or be empty")
	passwordFile := flag.String("password-file", "", "the file holding the password that encrypts the CA's keys")
	address := flag.String("address", "127.0.0.1:9443", "the address step-ca will listen on; its host is the TLS name")
	key := flag.String("key", "ML-DSA-65", "the ML-DSA set of the root's and the intermediate's keys")
	flag.Parse()
	line, err := run(*dir, *passwordFile, *address, *key)
	if err != nil {
		fmt.Fprintln(os.Stderr, "stepca:", err)
		os.Exit(1)
	}
	fmt.Println(line)
	fmt.Println(*dir)
}

func run(dir, passwordFile, address, key string) (string, error) {
	alg, ok := mlDsa[key]
	if !ok {
		return "", fmt.Errorf("-key %q: one of ML-DSA-44, ML-DSA-65 and ML-DSA-87", key)
	}
	if dir == "" || passwordFile == "" {
		return "", errors.New("-dir and -password-file are required")
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return "", fmt.Errorf("-address %q: %w", address, err)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if entries, err := os.ReadDir(abs); err == nil && len(entries) > 0 {
		return "", fmt.Errorf("%s is not empty", abs)
	}
	raw, err := os.ReadFile(passwordFile)
	if err != nil {
		return "", err
	}
	password := []byte(strings.TrimRightFunc(string(raw), unicode.IsSpace))
	if len(password) == 0 {
		return "", fmt.Errorf("%s holds no password", passwordFile)
	}
	// The pki package writes under STEPPATH, which step's path helpers read once, on first use: set it before.
	if err := os.Setenv("STEPPATH", abs); err != nil {
		return "", err
	}

	p, err := pki.New(apiv1.Options{Type: apiv1.SoftCAS, IsCreator: true},
		pki.WithAddress(address), pki.WithDNSNames([]string{host}), pki.WithProvisioner("admin"), pki.WithACME(),
		pki.WithSignatureAlgorithm(alg))
	if err != nil {
		return "", err
	}
	root, err := p.GenerateRootCertificate("Lab step-ca", "Lab", "lab", password)
	if err != nil {
		return "", fmt.Errorf("the root: %w", err)
	}
	if err := p.GenerateIntermediateCertificate("Lab step-ca", "Lab", "lab", root, password); err != nil {
		return "", fmt.Errorf("the intermediate: %w", err)
	}
	if err := p.WriteFiles(); err != nil {
		return "", err
	}
	if err := p.GenerateKeyPairs(password); err != nil {
		return "", fmt.Errorf("the JWK provisioner: %w", err)
	}
	cfg, err := p.GenerateConfig(func(c *config.Config) error {
		c.CRL = &config.CRLConfig{Enabled: true, GenerateOnRevoke: true}
		return nil
	})
	if err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(cfg, "", "\t")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(p.GetCAConfigPath(), append(b, '\n'), 0o600); err != nil {
		return "", err
	}

	rootCert, err := readCertificate(filepath.Join(abs, "certs", "root_ca.crt"))
	if err != nil {
		return "", err
	}
	intermediate, err := readCertificate(filepath.Join(abs, "certs", "intermediate_ca.crt"))
	if err != nil {
		return "", err
	}
	if err := intermediate.CheckSignatureFrom(rootCert); err != nil {
		return "", fmt.Errorf("the intermediate does not verify under the root: %w", err)
	}
	var names []string
	for _, prov := range cfg.AuthorityConfig.Provisioners {
		names = append(names, fmt.Sprintf("%s (%s)", prov.GetName(), prov.GetType()))
	}
	return fmt.Sprintf("%s's pki package made a root and an intermediate CA, %s; the provisioners %s; a CRL on each revocation; for https://%s",
		stepCaModule(), describe([]*x509.Certificate{rootCert, intermediate}), strings.Join(names, " and "), address), nil
}

func readCertificate(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s: no certificate", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

// describe says, for the root and then the intermediate, its key's set, its signature's and its path length.
func describe(certs []*x509.Certificate) string {
	parts := make([]string, 0, len(certs))
	for _, c := range certs {
		set := "a key of no ML-DSA set"
		if k, ok := c.PublicKey.(*mldsa.PublicKey); ok {
			set = "an " + k.Parameters().String() + " key"
		}
		parts = append(parts, fmt.Sprintf("%s signed with %s, pathLen %d", set, c.SignatureAlgorithm, c.MaxPathLen))
	}
	return strings.Join(parts, " and ")
}

// stepCaModule names the smallstep/certificates module this binary was built with, as its build information records it.
func stepCaModule() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, d := range info.Deps {
			if d.Path == "github.com/smallstep/certificates" {
				return d.Path + " " + d.Version
			}
		}
	}
	return "github.com/smallstep/certificates (version unknown)"
}
