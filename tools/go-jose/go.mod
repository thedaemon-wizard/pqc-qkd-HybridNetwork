// The checker of VERIFICATION_CHECKLIST row 4.4h.89 (CI-only): go-jose v4.1.9, whose ML-DSA (RFC 9964) needs
// Go 1.27's crypto/mldsa, reads and makes /ca's ACME keys and JWS.
module pqcqkd/tools/go-jose

go 1.27.0

require github.com/go-jose/go-jose/v4 v4.1.9
