// The checker of VERIFICATION_CHECKLIST row 4.4f.28 (CI-only): Tink for Go v2.9.0 (Apache-2.0), whose ML-DSA
// (FIPS 204) and SLH-DSA (FIPS 205) are its own pure-Go code and whose compositemldsa package makes and checks thirteen
// of RFC 10073's eighteen composites, answers the questions services/webui-frontend/src/lib/pki/tinkInterop.test.ts
// asks about /pki's signatures. It uses Tink's public API only: keys are made by a keyset.Manager from parameters (or
// built from raw bytes with each package's NewPublicKey), every key with no output prefix, and signatures come from
// signature.NewSigner and NewVerifier, JWTs from jwt.NewSigner and NewVerifier. One JSON request on stdin, one JSON
// answer on stdout; binary values are standard base64:
//
//	{"op":"algorithms"}                                  every ML-DSA instance and classical algorithm of Tink's
//	                                                     compositemldsa, whether Tink takes the pair, and its RFC 10073
//	                                                     name, if RFC 10073 has one
//	{"op":"sign","alg":A,"message":M}                    Tink makes a new key of A and signs M: the public key (for a
//	                                                     composite RFC 10073 section 4's ML-DSA key || traditional key),
//	                                                     the private key for ML-DSA (the seed) and SLH-DSA (FIPS 205's
//	                                                     SK.seed || SK.prf || PK.seed || PK.root), and the signature
//	{"op":"sign","alg":A,"message":M,"private":K}        the same with the given ML-DSA seed or SLH-DSA private key
//	{"op":"verify","alg":A,"public":P,"message":M,"signature":S}
//	                                                     whether Tink's verifier for P takes S over M
//	{"op":"public","alg":A,"private":K}                  the public key Tink makes from an ML-DSA seed or SLH-DSA key
//	{"op":"jwt-sign","alg":A,"claims":{...},"typ":"JWT"} Tink makes a new JWT ML-DSA key of A (no kid) and signs the
//	                                                     claims (iss, sub, aud, exp, iat and one custom string claim):
//	                                                     the public key and the compact JWT
//	{"op":"jwt-verify","alg":A,"public":P,"jwt":T,"issuer":I,"audience":U}
//	                                                     whether Tink's JWT verifier for P takes T, with the issuer and
//	                                                     audience expected, and the payload it gives back
//	{"op":"jwk-set","alg":A}                             jwt.JWKSetFromPublicKeysetHandle of a new JWT ML-DSA key's
//	                                                     public keyset
//	{"op":"jwk-read","jwkSet":{"keys":[...]}}            jwt.JWKSetToPublicKeysetHandle of the JWK set given
//
// A is a name /pki uses: ML-DSA-44, -65 or -87; SLH-DSA-SHA2-128s and the other eleven sets of FIPS 205; or a
// composite's name in RFC 10073 section 6, such as id-MLDSA65-ECDSA-P256-SHA512. The answer is {"ok":true,...} or
// {"ok":false,"error":"..."}, and the exit status 0 either way; a request it cannot read exits 2.
package main

import (
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"time"

	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/jwt"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtmldsa"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/secretdata"
	"github.com/tink-crypto/tink-go/v2/signature"
	"github.com/tink-crypto/tink-go/v2/signature/compositemldsa"
	"github.com/tink-crypto/tink-go/v2/signature/ecdsa"
	"github.com/tink-crypto/tink-go/v2/signature/ed25519"
	"github.com/tink-crypto/tink-go/v2/signature/mldsa"
	"github.com/tink-crypto/tink-go/v2/signature/rsassapkcs1"
	"github.com/tink-crypto/tink-go/v2/signature/rsassapss"
	"github.com/tink-crypto/tink-go/v2/signature/slhdsa"
)

type request struct {
	Op        string          `json:"op"`
	Alg       string          `json:"alg"`
	Message   string          `json:"message"`
	Public    string          `json:"public"`
	Private   string          `json:"private"`
	Signature string          `json:"signature"`
	Claims    map[string]any  `json:"claims"`
	Typ       string          `json:"typ"`
	JWT       string          `json:"jwt"`
	Issuer    string          `json:"issuer"`
	Audience  string          `json:"audience"`
	JWKSet    json.RawMessage `json:"jwkSet"`
}

type pairing struct {
	MLDSA     string `json:"mldsa"`
	Classical string `json:"classical"`
	Accepted  bool   `json:"accepted"`
	RFC10073  string `json:"rfc10073,omitempty"`
}

type answer struct {
	OK         bool      `json:"ok"`
	Error      string    `json:"error,omitempty"`
	Public     string    `json:"public,omitempty"`
	Private    string    `json:"private,omitempty"`
	Signature  string    `json:"signature,omitempty"`
	JWT        string    `json:"jwt,omitempty"`
	Payload    string    `json:"payload,omitempty"`
	JWKSet     string    `json:"jwkSet,omitempty"`
	Algorithms []pairing `json:"algorithms,omitempty"`
}

var std = base64.StdEncoding

// --- the algorithms ---------------------------------------------------------------------------------------------

var mldsaInstances = map[string]mldsa.Instance{"ML-DSA-44": mldsa.MLDSA44, "ML-DSA-65": mldsa.MLDSA65, "ML-DSA-87": mldsa.MLDSA87}

type slhSet struct {
	hash    slhdsa.HashType
	keySize int // FIPS 205's private key, 4n bytes
	sigType slhdsa.SignatureType
}

var slhSets = map[string]slhSet{}

func init() {
	for _, h := range []struct {
		name string
		t    slhdsa.HashType
	}{{"SHA2", slhdsa.SHA2}, {"SHAKE", slhdsa.SHAKE}} {
		for _, n := range []struct {
			bits    string
			keySize int
		}{{"128", 64}, {"192", 96}, {"256", 128}} {
			slhSets[fmt.Sprintf("SLH-DSA-%s-%ss", h.name, n.bits)] = slhSet{h.t, n.keySize, slhdsa.SmallSignature}
			slhSets[fmt.Sprintf("SLH-DSA-%s-%sf", h.name, n.bits)] = slhSet{h.t, n.keySize, slhdsa.FastSigning}
		}
	}
}

var compositeInstances = []struct {
	name string
	i    compositemldsa.MLDSAInstance
	m    mldsa.Instance
}{{"ML-DSA-44", compositemldsa.MLDSA44, mldsa.MLDSA44}, {"ML-DSA-65", compositemldsa.MLDSA65, mldsa.MLDSA65}, {"ML-DSA-87", compositemldsa.MLDSA87, mldsa.MLDSA87}}

var classicalAlgorithms = []struct {
	name string
	c    compositemldsa.ClassicalAlgorithm
}{
	{"Ed25519", compositemldsa.Ed25519}, {"ECDSA-P256", compositemldsa.ECDSAP256}, {"ECDSA-P384", compositemldsa.ECDSAP384},
	{"ECDSA-P521", compositemldsa.ECDSAP521}, {"RSA3072-PSS", compositemldsa.RSA3072PSS}, {"RSA4096-PSS", compositemldsa.RSA4096PSS},
	{"RSA3072-PKCS1", compositemldsa.RSA3072PKCS1}, {"RSA4096-PKCS1", compositemldsa.RSA4096PKCS1},
}

// The name RFC 10073 section 6 gives each pair of Tink's enums that it has, written out rather than derived, so that
// what Tink takes is compared with the RFC's list and not with a rule copied from Tink.
var rfc10073Names = map[[2]string]string{
	{"ML-DSA-44", "Ed25519"}:       "id-MLDSA44-Ed25519-SHA512",
	{"ML-DSA-44", "ECDSA-P256"}:    "id-MLDSA44-ECDSA-P256-SHA256",
	{"ML-DSA-65", "RSA3072-PSS"}:   "id-MLDSA65-RSA3072-PSS-SHA512",
	{"ML-DSA-65", "RSA3072-PKCS1"}: "id-MLDSA65-RSA3072-PKCS15-SHA512",
	{"ML-DSA-65", "RSA4096-PSS"}:   "id-MLDSA65-RSA4096-PSS-SHA512",
	{"ML-DSA-65", "RSA4096-PKCS1"}: "id-MLDSA65-RSA4096-PKCS15-SHA512",
	{"ML-DSA-65", "ECDSA-P256"}:    "id-MLDSA65-ECDSA-P256-SHA512",
	{"ML-DSA-65", "ECDSA-P384"}:    "id-MLDSA65-ECDSA-P384-SHA512",
	{"ML-DSA-65", "Ed25519"}:       "id-MLDSA65-Ed25519-SHA512",
	{"ML-DSA-87", "ECDSA-P384"}:    "id-MLDSA87-ECDSA-P384-SHA512",
	{"ML-DSA-87", "RSA3072-PSS"}:   "id-MLDSA87-RSA3072-PSS-SHA512",
	{"ML-DSA-87", "RSA4096-PSS"}:   "id-MLDSA87-RSA4096-PSS-SHA512",
	{"ML-DSA-87", "ECDSA-P521"}:    "id-MLDSA87-ECDSA-P521-SHA512",
}

type composite struct {
	mldsa     mldsa.Instance
	instance  compositemldsa.MLDSAInstance
	classical compositemldsa.ClassicalAlgorithm
	pkBytes   int // the ML-DSA public key's length (FIPS 204 Table 2)
}

var mldsaPublicKeyBytes = map[mldsa.Instance]int{mldsa.MLDSA44: 1312, mldsa.MLDSA65: 1952, mldsa.MLDSA87: 2592}

func compositeByName(name string) (composite, bool) {
	for _, i := range compositeInstances {
		for _, c := range classicalAlgorithms {
			if rfc10073Names[[2]string{i.name, c.name}] == name {
				return composite{i.m, i.i, c.c, mldsaPublicKeyBytes[i.m]}, true
			}
		}
	}
	return composite{}, false
}

func algorithms() []pairing {
	var out []pairing
	for _, i := range compositeInstances {
		for _, c := range classicalAlgorithms {
			_, err := compositemldsa.NewParameters(c.c, i.i, compositemldsa.VariantNoPrefix)
			out = append(out, pairing{i.name, c.name, err == nil, rfc10073Names[[2]string{i.name, c.name}]})
		}
	}
	return out
}

// --- parameters, as Tink's compositemldsa expects each half (internal/signature/compositemldsa, at v2.9.0) ---------

func mldsaParams(i mldsa.Instance) (*mldsa.Parameters, error) {
	return mldsa.NewParameters(i, mldsa.VariantNoPrefix)
}

func classicalParams(c compositemldsa.ClassicalAlgorithm) (key.Parameters, error) {
	switch c {
	case compositemldsa.Ed25519:
		p, err := ed25519.NewParameters(ed25519.VariantNoPrefix)
		return &p, err
	case compositemldsa.ECDSAP256:
		return ecdsa.NewParameters(ecdsa.NistP256, ecdsa.SHA256, ecdsa.DER, ecdsa.VariantNoPrefix)
	case compositemldsa.ECDSAP384:
		return ecdsa.NewParameters(ecdsa.NistP384, ecdsa.SHA384, ecdsa.DER, ecdsa.VariantNoPrefix)
	case compositemldsa.ECDSAP521:
		return ecdsa.NewParameters(ecdsa.NistP521, ecdsa.SHA512, ecdsa.DER, ecdsa.VariantNoPrefix)
	case compositemldsa.RSA3072PSS:
		return rsassapss.NewParameters(rsassapss.ParametersValues{ModulusSizeBits: 3072, SigHashType: rsassapss.SHA256,
			MGF1HashType: rsassapss.SHA256, PublicExponent: 65537, SaltLengthBytes: 32}, rsassapss.VariantNoPrefix)
	case compositemldsa.RSA4096PSS:
		return rsassapss.NewParameters(rsassapss.ParametersValues{ModulusSizeBits: 4096, SigHashType: rsassapss.SHA384,
			MGF1HashType: rsassapss.SHA384, PublicExponent: 65537, SaltLengthBytes: 48}, rsassapss.VariantNoPrefix)
	case compositemldsa.RSA3072PKCS1:
		return rsassapkcs1.NewParameters(3072, rsassapkcs1.SHA256, 65537, rsassapkcs1.VariantNoPrefix)
	case compositemldsa.RSA4096PKCS1:
		return rsassapkcs1.NewParameters(4096, rsassapkcs1.SHA384, 65537, rsassapkcs1.VariantNoPrefix)
	}
	return nil, fmt.Errorf("classical algorithm %v", c)
}

func slhParams(s slhSet) (*slhdsa.Parameters, error) {
	return slhdsa.NewParameters(s.hash, s.keySize, s.sigType, slhdsa.VariantNoPrefix)
}

// params gives Tink's parameters for a name /pki uses.
func params(alg string) (key.Parameters, error) {
	if i, ok := mldsaInstances[alg]; ok {
		return mldsaParams(i)
	}
	if s, ok := slhSets[alg]; ok {
		return slhParams(s)
	}
	if c, ok := compositeByName(alg); ok {
		return compositemldsa.NewParameters(c.classical, c.instance, compositemldsa.VariantNoPrefix)
	}
	return nil, fmt.Errorf("not an algorithm Tink 2.9.0 has: %q", alg)
}

// --- RFC 10073 section 4's encodings of a composite public key ------------------------------------------------------

// rsaPublicKey is RSAPublicKey (RFC 8017 A.1.1).
type rsaPublicKey struct {
	N *big.Int
	E int
}

func encodeComposite(k *compositemldsa.PublicKey) ([]byte, error) {
	trad, err := encodeClassical(k.ClassicalPublicKey())
	if err != nil {
		return nil, err
	}
	return append(k.MLDSAPublicKey().KeyBytes(), trad...), nil
}

func encodeClassical(k key.Key) ([]byte, error) {
	switch k := k.(type) {
	case *ed25519.PublicKey:
		return k.KeyBytes(), nil
	case *ecdsa.PublicKey:
		return k.PublicPoint(), nil
	case *rsassapss.PublicKey:
		return asn1.Marshal(rsaPublicKey{new(big.Int).SetBytes(k.Modulus()), k.Parameters().(*rsassapss.Parameters).PublicExponent()})
	case *rsassapkcs1.PublicKey:
		return asn1.Marshal(rsaPublicKey{new(big.Int).SetBytes(k.Modulus()), k.Parameters().(*rsassapkcs1.Parameters).PublicExponent()})
	}
	return nil, fmt.Errorf("a classical key of type %T", k)
}

func decodeClassical(c compositemldsa.ClassicalAlgorithm, b []byte) (key.Key, error) {
	p, err := classicalParams(c)
	if err != nil {
		return nil, err
	}
	switch p := p.(type) {
	case *ed25519.Parameters:
		return ed25519.NewPublicKey(b, 0, *p)
	case *ecdsa.Parameters:
		return ecdsa.NewPublicKey(b, 0, p)
	}
	var rsa rsaPublicKey
	rest, err := asn1.Unmarshal(b, &rsa)
	if err != nil {
		return nil, fmt.Errorf("the traditional key is not an RSAPublicKey: %v", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("bytes after the RSAPublicKey")
	}
	if rsa.E != 65537 {
		return nil, fmt.Errorf("public exponent %d: Tink's composite RSA keys take 65537 only", rsa.E)
	}
	switch p := p.(type) {
	case *rsassapss.Parameters:
		return rsassapss.NewPublicKey(rsa.N.Bytes(), 0, p)
	case *rsassapkcs1.Parameters:
		return rsassapkcs1.NewPublicKey(rsa.N.Bytes(), 0, p)
	}
	return nil, fmt.Errorf("parameters of type %T", p)
}

// publicKey builds Tink's public key of alg from the raw bytes /pki uses.
func publicKey(alg string, b []byte) (key.Key, error) {
	p, err := params(alg)
	if err != nil {
		return nil, err
	}
	switch p := p.(type) {
	case *mldsa.Parameters:
		return mldsa.NewPublicKey(b, 0, p)
	case *slhdsa.Parameters:
		return slhdsa.NewPublicKey(b, 0, p)
	case *compositemldsa.Parameters:
		c, _ := compositeByName(alg)
		if len(b) <= c.pkBytes {
			return nil, fmt.Errorf("a %d-byte composite key; its ML-DSA key alone is %d bytes", len(b), c.pkBytes)
		}
		mp, err := mldsaParams(c.mldsa)
		if err != nil {
			return nil, err
		}
		mk, err := mldsa.NewPublicKey(b[:c.pkBytes], 0, mp)
		if err != nil {
			return nil, err
		}
		ck, err := decodeClassical(c.classical, b[c.pkBytes:])
		if err != nil {
			return nil, err
		}
		return compositemldsa.NewPublicKey(mk, ck, 0, p)
	}
	return nil, fmt.Errorf("parameters of type %T", p)
}

// privateKey builds Tink's private key of alg from an ML-DSA seed or an SLH-DSA private key.
func privateKey(alg string, b []byte) (key.Key, error) {
	p, err := params(alg)
	if err != nil {
		return nil, err
	}
	s := secretdata.NewBytesFromData(b, insecuresecretdataaccess.Token{})
	switch p := p.(type) {
	case *mldsa.Parameters:
		return mldsa.NewPrivateKey(s, 0, p)
	case *slhdsa.Parameters:
		return slhdsa.NewPrivateKey(s, 0, p)
	}
	return nil, fmt.Errorf("%s: only an ML-DSA or SLH-DSA private key is read here", alg)
}

// encodePublic gives the raw bytes /pki uses for Tink's public key.
func encodePublic(k key.Key) ([]byte, error) {
	switch k := k.(type) {
	case *mldsa.PublicKey:
		return k.KeyBytes(), nil
	case *slhdsa.PublicKey:
		return k.KeyBytes(), nil
	case *compositemldsa.PublicKey:
		return encodeComposite(k)
	case *jwtmldsa.PublicKey:
		return k.KeyBytes(), nil
	}
	return nil, fmt.Errorf("a public key of type %T", k)
}

func encodePrivate(k key.Key) []byte {
	switch k := k.(type) {
	case *mldsa.PrivateKey:
		return k.PrivateKeyBytes().Data(insecuresecretdataaccess.Token{})
	case *slhdsa.PrivateKey:
		return k.PrivateKeyBytes().Data(insecuresecretdataaccess.Token{})
	}
	return nil
}

// --- keysets --------------------------------------------------------------------------------------------------------

// handleOf makes a keyset with one key, primary: a new one from parameters, or the one given.
func handleOf(p key.Parameters, k key.Key) (*keyset.Handle, error) {
	m := keyset.NewManager()
	var id uint32
	var err error
	if k != nil {
		id, err = m.AddKey(k)
	} else {
		id, err = m.AddNewKeyFromParameters(p)
	}
	if err != nil {
		return nil, err
	}
	if err := m.SetPrimary(id); err != nil {
		return nil, err
	}
	return m.Handle()
}

func primaryKey(h *keyset.Handle) (key.Key, error) {
	e, err := h.Primary()
	if err != nil {
		return nil, err
	}
	return e.Key(), nil
}

// --- the operations -------------------------------------------------------------------------------------------------

func decode(name, b64 string) ([]byte, error) {
	b, err := std.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("%s is not base64: %v", name, err)
	}
	return b, nil
}

func sign(req request) (answer, error) {
	msg, err := decode("message", req.Message)
	if err != nil {
		return answer{}, err
	}
	p, err := params(req.Alg)
	if err != nil {
		return answer{}, err
	}
	var given key.Key
	if req.Private != "" {
		raw, err := decode("private", req.Private)
		if err != nil {
			return answer{}, err
		}
		if given, err = privateKey(req.Alg, raw); err != nil {
			return answer{}, err
		}
	}
	h, err := handleOf(p, given)
	if err != nil {
		return answer{}, err
	}
	signer, err := signature.NewSigner(h)
	if err != nil {
		return answer{}, err
	}
	sig, err := signer.Sign(msg)
	if err != nil {
		return answer{}, err
	}
	priv, err := primaryKey(h)
	if err != nil {
		return answer{}, err
	}
	pub, err := h.Public()
	if err != nil {
		return answer{}, err
	}
	pk, err := primaryKey(pub)
	if err != nil {
		return answer{}, err
	}
	pkBytes, err := encodePublic(pk)
	if err != nil {
		return answer{}, err
	}
	out := answer{OK: true, Public: std.EncodeToString(pkBytes), Signature: std.EncodeToString(sig)}
	if b := encodePrivate(priv); b != nil {
		out.Private = std.EncodeToString(b)
	}
	return out, nil
}

func verify(req request) (answer, error) {
	pub, err := decode("public", req.Public)
	if err != nil {
		return answer{}, err
	}
	msg, err := decode("message", req.Message)
	if err != nil {
		return answer{}, err
	}
	sig, err := decode("signature", req.Signature)
	if err != nil {
		return answer{}, err
	}
	k, err := publicKey(req.Alg, pub)
	if err != nil {
		return answer{}, err
	}
	h, err := handleOf(nil, k)
	if err != nil {
		return answer{}, err
	}
	v, err := signature.NewVerifier(h)
	if err != nil {
		return answer{}, err
	}
	if err := v.Verify(sig, msg); err != nil {
		return answer{}, err
	}
	return answer{OK: true}, nil
}

func public(req request) (answer, error) {
	raw, err := decode("private", req.Private)
	if err != nil {
		return answer{}, err
	}
	k, err := privateKey(req.Alg, raw)
	if err != nil {
		return answer{}, err
	}
	pk, err := k.(interface{ PublicKey() (key.Key, error) }).PublicKey()
	if err != nil {
		return answer{}, err
	}
	b, err := encodePublic(pk)
	if err != nil {
		return answer{}, err
	}
	return answer{OK: true, Public: std.EncodeToString(b)}, nil
}

var jwtAlgorithms = map[string]jwtmldsa.Algorithm{"ML-DSA-44": jwtmldsa.MLDSA44, "ML-DSA-65": jwtmldsa.MLDSA65, "ML-DSA-87": jwtmldsa.MLDSA87}

func jwtParams(alg string) (*jwtmldsa.Parameters, error) {
	a, ok := jwtAlgorithms[alg]
	if !ok {
		return nil, fmt.Errorf("not a JWT ML-DSA algorithm of Tink 2.9.0: %q", alg)
	}
	return jwtmldsa.NewParameters(jwtmldsa.IgnoredKID, a)
}

func claimString(c map[string]any, name string) *string {
	if s, ok := c[name].(string); ok {
		return &s
	}
	return nil
}

func claimTime(c map[string]any, name string) *time.Time {
	if f, ok := c[name].(float64); ok {
		t := time.Unix(int64(f), 0)
		return &t
	}
	return nil
}

func jwtSign(req request) (answer, error) {
	p, err := jwtParams(req.Alg)
	if err != nil {
		return answer{}, err
	}
	h, err := handleOf(p, nil)
	if err != nil {
		return answer{}, err
	}
	signer, err := jwt.NewSigner(h)
	if err != nil {
		return answer{}, err
	}
	custom := map[string]any{}
	for name, value := range req.Claims {
		switch name {
		case "iss", "sub", "aud", "exp", "iat":
		default:
			custom[name] = value
		}
	}
	opts := &jwt.RawJWTOptions{Issuer: claimString(req.Claims, "iss"), Subject: claimString(req.Claims, "sub"),
		Audience: claimString(req.Claims, "aud"), ExpiresAt: claimTime(req.Claims, "exp"), IssuedAt: claimTime(req.Claims, "iat"),
		CustomClaims: custom}
	if req.Typ != "" {
		opts.TypeHeader = &req.Typ
	}
	raw, err := jwt.NewRawJWT(opts)
	if err != nil {
		return answer{}, err
	}
	token, err := signer.SignAndEncode(raw)
	if err != nil {
		return answer{}, err
	}
	pub, err := h.Public()
	if err != nil {
		return answer{}, err
	}
	pk, err := primaryKey(pub)
	if err != nil {
		return answer{}, err
	}
	b, err := encodePublic(pk)
	if err != nil {
		return answer{}, err
	}
	return answer{OK: true, Public: std.EncodeToString(b), JWT: token}, nil
}

func jwtVerify(req request) (answer, error) {
	p, err := jwtParams(req.Alg)
	if err != nil {
		return answer{}, err
	}
	b, err := decode("public", req.Public)
	if err != nil {
		return answer{}, err
	}
	k, err := jwtmldsa.NewPublicKey(jwtmldsa.PublicKeyOpts{KeyBytes: b, Parameters: p})
	if err != nil {
		return answer{}, err
	}
	h, err := handleOf(nil, k)
	if err != nil {
		return answer{}, err
	}
	v, err := jwt.NewVerifier(h)
	if err != nil {
		return answer{}, err
	}
	opts := &jwt.ValidatorOpts{ExpectedIssuer: &req.Issuer, ExpectedAudience: &req.Audience, IgnoreTypeHeader: true}
	validator, err := jwt.NewValidator(opts)
	if err != nil {
		return answer{}, err
	}
	verified, err := v.VerifyAndDecode(req.JWT, validator)
	if err != nil {
		return answer{}, err
	}
	payload, err := verified.JSONPayload()
	if err != nil {
		return answer{}, err
	}
	return answer{OK: true, Payload: string(payload)}, nil
}

// jwkSet asks Tink for the JWK set (RFC 7517) of a new JWT ML-DSA key's public keyset.
func jwkSet(req request) (answer, error) {
	p, err := jwtParams(req.Alg)
	if err != nil {
		return answer{}, err
	}
	h, err := handleOf(p, nil)
	if err != nil {
		return answer{}, err
	}
	pub, err := h.Public()
	if err != nil {
		return answer{}, err
	}
	set, err := jwt.JWKSetFromPublicKeysetHandle(pub)
	if err != nil {
		return answer{}, err
	}
	return answer{OK: true, JWKSet: string(set)}, nil
}

// jwkRead asks Tink for a public keyset from the JWK set given.
func jwkRead(req request) (answer, error) {
	h, err := jwt.JWKSetToPublicKeysetHandle(req.JWKSet)
	if err != nil {
		return answer{}, err
	}
	if _, err := jwt.NewVerifier(h); err != nil {
		return answer{}, err
	}
	return answer{OK: true}, nil
}

func run(req request) (answer, error) {
	switch req.Op {
	case "algorithms":
		return answer{OK: true, Algorithms: algorithms()}, nil
	case "sign":
		return sign(req)
	case "verify":
		return verify(req)
	case "public":
		return public(req)
	case "jwt-sign":
		return jwtSign(req)
	case "jwt-verify":
		return jwtVerify(req)
	case "jwk-set":
		return jwkSet(req)
	case "jwk-read":
		return jwkRead(req)
	}
	return answer{}, fmt.Errorf("no operation %q", req.Op)
}

func main() {
	in, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	var req request
	if err := json.Unmarshal(in, &req); err != nil {
		fmt.Fprintln(os.Stderr, "the request is not JSON:", err)
		os.Exit(2)
	}
	out, err := run(req)
	if err != nil {
		out = answer{OK: false, Error: err.Error()}
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
