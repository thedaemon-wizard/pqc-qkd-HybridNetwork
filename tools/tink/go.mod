// The checker of VERIFICATION_CHECKLIST row 4.4f.28 (CI-only): Tink for Go v2.9.0, whose ML-DSA and SLH-DSA are its
// own pure-Go code and whose compositemldsa package has thirteen of RFC 10073's composites, and /pki check each
// other's signatures, and Tink's JWT ML-DSA tokens are read by the page, go-jose and panva/jose.
module pqcqkd/tools/tink

go 1.27.0

require github.com/tink-crypto/tink-go/v2 v2.9.0

require (
	golang.org/x/crypto v0.53.0 // indirect
	golang.org/x/sys v0.46.0 // indirect
	google.golang.org/protobuf v1.36.11 // indirect
)
