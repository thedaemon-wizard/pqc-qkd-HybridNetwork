// The x/crypto peer of VERIFICATION_CHECKLIST row 4.4m.1 (CI-only): golang.org/x/crypto/ssh v0.61.0, whose ML-DSA
// host keys (draft-sfluhrer-ssh-mldsa-08 and draft-ietf-sshm-composite-sigs-01) need Go 1.27's crypto/mldsa.
module pqcqkd/tools/ssh-mldsa/xcrypto

go 1.27.0

require golang.org/x/crypto v0.61.0

require golang.org/x/sys v0.51.0 // indirect
