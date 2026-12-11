// The checker of VERIFICATION_CHECKLIST row 4.4h.91 (CI-only): eggsampler/acme v3.9.0, whose ML-DSA account keys need
// Go 1.27's crypto/mldsa, against Let's Encrypt's Boulder run from its own docker-compose.yml.
module pqcqkd/tools/boulder-acme

go 1.27.0

require github.com/eggsampler/acme/v3 v3.9.0
