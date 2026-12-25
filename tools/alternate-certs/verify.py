"""pyca/cryptography on one TLS server certificate, for verifiers_agree.py: verify.py ROOT LEAF HOST.

It exits 0 if the X.509 verifier, with its default Web PKI policy, takes LEAF for HOST under ROOT now, and 1 with its
error if not.
"""

import sys
from pathlib import Path

from cryptography import x509
from cryptography.x509 import verification

root, leaf = (x509.load_pem_x509_certificate(Path(p).read_bytes()) for p in sys.argv[1:3])
verifier = verification.PolicyBuilder().store(verification.Store([root])).build_server_verifier(x509.DNSName(sys.argv[3]))
try:
    verifier.verify(leaf, [])
except verification.VerificationError as e:
    sys.exit(str(e))
