// The checker of VERIFICATION_CHECKLIST row 4.4h.89 (CI-only): go-jose v4.1.9 (Apache-2.0), the Go JOSE library that
// added ML-DSA (RFC 9964) in v4.1.8 through Go 1.27's crypto/mldsa, answers the questions that
// services/webui-frontend/src/lib/pki/joseFromGoJose.test.ts asks about /ca's ACME account keys and JWS. One JSON
// request on stdin, one JSON answer on stdout:
//
//	{"op":"verify-embedded","jws":FLATTENED}   verify with the key in the protected header's jwk, as an ACME server
//	                                           does for newAccount (RFC 8555 section 6.2)
//	{"op":"verify","jws":JWS,"jwk":PUBLIC}     verify a flattened or compact JWS with the given public JWK
//	{"op":"thumbprint","jwk":JWK}              the JWK Thumbprint (RFC 7638, with RFC 9964 section 6's members)
//	{"op":"sign","jwk":PRIVATE,"payload":B64U,"header":{"nonce":"...","url":"..."},"embed_jwk":true}
//	                                           a flattened JWS; with embed_jwk, the public JWK in the protected header
//	{"op":"generate","alg":"ML-DSA-65"}        a new key: its private JWK (priv the seed) and its public JWK
//	{"op":"read-private","jwk":PRIVATE}        the public JWK go-jose makes from a private JWK
//
// The answer is {"ok":true,...} or {"ok":false,"error":"..."}, and the exit status 0 either way; a request it cannot
// read exits 2.
package main

import (
	"crypto"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	jose "github.com/go-jose/go-jose/v4"
)

type request struct {
	Op       string            `json:"op"`
	JWS      string            `json:"jws"`
	JWK      json.RawMessage   `json:"jwk"`
	Alg      string            `json:"alg"`
	Payload  string            `json:"payload"`
	Header   map[string]string `json:"header"`
	EmbedJWK bool              `json:"embed_jwk"`
}

type answer struct {
	OK         bool            `json:"ok"`
	Error      string          `json:"error,omitempty"`
	Payload    string          `json:"payload,omitempty"`
	Alg        string          `json:"alg,omitempty"`
	Thumbprint string          `json:"thumbprint,omitempty"`
	JWS        json.RawMessage `json:"jws,omitempty"`
	Private    json.RawMessage `json:"private_jwk,omitempty"`
	Public     json.RawMessage `json:"public_jwk,omitempty"`
}

// The algorithms a JWS may name; go-jose refuses any other before it verifies.
var algs = []jose.SignatureAlgorithm{jose.MLDSA44, jose.MLDSA65, jose.MLDSA87}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func params(alg string) (mldsa.Parameters, error) {
	switch jose.SignatureAlgorithm(alg) {
	case jose.MLDSA44:
		return mldsa.MLDSA44(), nil
	case jose.MLDSA65:
		return mldsa.MLDSA65(), nil
	case jose.MLDSA87:
		return mldsa.MLDSA87(), nil
	}
	return mldsa.Parameters{}, fmt.Errorf("not an ML-DSA algorithm: %q", alg)
}

func readJWK(raw json.RawMessage) (*jose.JSONWebKey, error) {
	var k jose.JSONWebKey
	if err := k.UnmarshalJSON(raw); err != nil {
		return nil, err
	}
	if !k.Valid() {
		return nil, errors.New("the JWK is not a valid key")
	}
	return &k, nil
}

func thumbprint(k *jose.JSONWebKey) (string, error) {
	tp, err := k.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return b64u(tp), nil
}

func run(req request) (answer, error) {
	switch req.Op {
	case "verify-embedded":
		obj, err := jose.ParseSigned(req.JWS, algs)
		if err != nil {
			return answer{}, err
		}
		if len(obj.Signatures) != 1 {
			return answer{}, fmt.Errorf("%d signatures, not one", len(obj.Signatures))
		}
		jwk := obj.Signatures[0].Protected.JSONWebKey
		if jwk == nil {
			return answer{}, errors.New("no jwk in the protected header")
		}
		payload, err := obj.Verify(jwk)
		if err != nil {
			return answer{}, err
		}
		tp, err := thumbprint(jwk)
		if err != nil {
			return answer{}, err
		}
		return answer{OK: true, Payload: b64u(payload), Alg: obj.Signatures[0].Protected.Algorithm, Thumbprint: tp}, nil
	case "verify":
		key, err := readJWK(req.JWK)
		if err != nil {
			return answer{}, err
		}
		obj, err := jose.ParseSigned(req.JWS, algs)
		if err != nil {
			return answer{}, err
		}
		payload, err := obj.Verify(key)
		if err != nil {
			return answer{}, err
		}
		return answer{OK: true, Payload: b64u(payload), Alg: obj.Signatures[0].Protected.Algorithm}, nil
	case "thumbprint":
		key, err := readJWK(req.JWK)
		if err != nil {
			return answer{}, err
		}
		tp, err := thumbprint(key)
		if err != nil {
			return answer{}, err
		}
		return answer{OK: true, Thumbprint: tp}, nil
	case "sign":
		key, err := readJWK(req.JWK)
		if err != nil {
			return answer{}, err
		}
		if key.IsPublic() {
			return answer{}, errors.New("a public key cannot sign")
		}
		payload, err := base64.RawURLEncoding.DecodeString(req.Payload)
		if err != nil {
			return answer{}, err
		}
		opts := &jose.SignerOptions{EmbedJWK: req.EmbedJWK, ExtraHeaders: map[jose.HeaderKey]interface{}{}}
		for name, value := range req.Header {
			opts.ExtraHeaders[jose.HeaderKey(name)] = value
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(key.Algorithm), Key: key.Key}, opts)
		if err != nil {
			return answer{}, err
		}
		obj, err := signer.Sign(payload)
		if err != nil {
			return answer{}, err
		}
		return answer{OK: true, JWS: json.RawMessage(obj.FullSerialize())}, nil
	case "generate":
		p, err := params(req.Alg)
		if err != nil {
			return answer{}, err
		}
		sk, err := mldsa.GenerateKey(p)
		if err != nil {
			return answer{}, err
		}
		priv := jose.JSONWebKey{Key: sk, Algorithm: req.Alg}
		privJSON, err := priv.MarshalJSON()
		if err != nil {
			return answer{}, err
		}
		pubJSON, err := priv.Public().MarshalJSON()
		if err != nil {
			return answer{}, err
		}
		return answer{OK: true, Private: privJSON, Public: pubJSON}, nil
	case "read-private":
		key, err := readJWK(req.JWK)
		if err != nil {
			return answer{}, err
		}
		if key.IsPublic() {
			return answer{}, errors.New("not a private key")
		}
		pubJSON, err := key.Public().MarshalJSON()
		if err != nil {
			return answer{}, err
		}
		return answer{OK: true, Public: pubJSON}, nil
	}
	return answer{}, fmt.Errorf("unknown op %q", req.Op)
}

func main() {
	in, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	var req request
	if err := json.Unmarshal(in, &req); err != nil {
		fmt.Fprintln(os.Stderr, "a request it cannot read:", err)
		os.Exit(2)
	}
	ans, err := run(req)
	if err != nil {
		ans = answer{OK: false, Error: err.Error()}
	}
	if err := json.NewEncoder(os.Stdout).Encode(ans); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
