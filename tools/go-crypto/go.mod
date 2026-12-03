// The checker of VERIFICATION_CHECKLIST row 4.4i.10: go-crypto 1.5.2 (submodules/go-crypto, BSD-3-Clause), built from
// the submodule through the replace below, reads what the OpenPGP lab writes and makes its own for the lab to read.
// CI-only (job enterprise-pki); nothing of it is shipped.
module gocryptoagrees

go 1.27

require github.com/ProtonMail/go-crypto v1.5.2

require (
	github.com/cloudflare/circl v1.6.3 // indirect
	golang.org/x/crypto v0.41.0 // indirect
	golang.org/x/sys v0.35.0 // indirect
)

replace github.com/ProtonMail/go-crypto => ../../submodules/go-crypto
