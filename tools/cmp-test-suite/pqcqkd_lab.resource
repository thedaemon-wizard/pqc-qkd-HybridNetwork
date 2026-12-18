*** Settings ***
Documentation       The environment for /ca's issuing CA of the PQC-QKD testbed, served over HTTP on the runner's
...                 loopback address by src/lib/pki/cmpSiemens.test.ts (checklist row 4.4h.108).
...                 tools/cmp-test-suite/run_suite.py copies this file into the suite's config directory and gives
...                 the address and the lab's shared secret on the command line, so neither is written here.
...                 Each value below says what /ca's CA implements: the PBMAC1 exchange for an end entity that holds
...                 no certificate (ir, ip, certConf, pkiconf), an ML-DSA key and nothing else in it, and an ML-KEM
...                 certificate by the indirect method (cr) for an end entity it issued a certificate to; cmp2021
...                 alone; no implicit confirmation, p10cr, kur, rr, support messages, KGA or nested messages.


*** Variables ***
# Given on the command line by run_suite.py.
${CA_BASE_URL}                                    http://localhost/
${CA_CMP_URL}                                     http://localhost/pkix
${PRESHARED_SECRET}                               ${None}
# The server answers whatever path a request is sent to.
${APPEND_PKIBODY_URL_SUFFIX}                      ${False}
${INIT_SUFFIX}                                    pkix
${ISSUING_SUFFIX}                                 pkix
${PQ_ISSUING_SUFFIX}                              pkix
${PQ_STATEFUL_ISSUING_SUFFIX}                     pkix
${COMPOSITE_URL_PREFIX}                           pkix
${CATALYST_ISSUING}                               pkix
${CATALYST_SIGNATURE}                             pkix
${CHAMELEON_SUFFIX}                               pkix
${RELATED_CERT_SUFFIX}                            pkix
${MULTI_AUTH_SUFFIX}                              pkix
${CERT_DISCOVERY_SUFFIX}                          pkix
${URI_RELATED_CERT}                               ${None}
${NEG_URI_RELATED_CERT}                           ${None}

# The suite issues itself a first certificate with MAC-based protection (RFC 9483 section 4.1.5): the lab's
# reference number, in the sender's commonName and in senderKID, and its shared secret, with PBMAC1.
${ISSUED_KEY}                                     ${None}
${ISSUED_CERT}                                    ${None}
${INITIAL_KEY_PATH}                               ${None}
${INITIAL_CERT_PATH}                              ${None}
${INITIAL_KEY_PASSWORD}                           ${None}
${SENDER}                                         CN=pqcqkd-lab-device-0001
${RECIPIENT}                                      CN=Lab issuing CA (simulated)
${DEFAULT_X509NAME}                               CN=pqcqkd-lab-device-0001
${ALLOW_ONLY_ONE_SENDER}                          ${True}
${DEFAULT_PROTECTION}                             signature
${ALLOW_MAC_PROTECTION}                           ${True}
${ALLOW_IR_MAC_BASED}                             ${True}
${ALLOW_CR_MAC_BASED}                             ${False}
${ALLOW_P10CR_MAC_BASED}                          ${False}
${DEFAULT_MAC_ALGORITHM}                          pbmac1
${STRICT_MAC_VALIDATION}                          ${True}
${SUPPORT_DIRECTORY_CHOICE_FOR_MAC_PROTECTION}    ${True}
${ALLOW_MAC_PROTECTED_SUPPORT_MSG}                ${False}

# The profile: RFC 9483, with the algorithms RFC 9481 makes mandatory not enforced, and the CA's answers checked.
${LWCMP}                                          ${True}
${ENFORCE_RFC9481}                                ${False}
${STRICT}                                         ${True}
${FAILINFO_MUST_BE_CORRECT}                       ${True}
${IRELEVANT_MESSAGETIME}                          ${False}
${MAX_ALLOW_TIME_INTERVAL_RECEIVED}               ${-501}
${ALLOWED_TIME_INTERVAL}                          ${300}
${ALLOWED_FRESHNESS}                              500
${ALLOW_NULL_INSTEAD_OF_ABSENT}                   ${False}
${EXTENDED_KEY_USAGE_STRICTNESS}                  LAX
${KEY_USAGE_STRICTNESS}                           LAX

# The CA publishes a certificate only after its certConf, and grants no implicit confirmation. The suite's setup then
# confirms its first certificate before it holds a certificate to protect the certConf with; run_suite.py gives that
# certConf the protection of the ir it answers (its variable file, CERT_CONF_DEF_VALS and DEFAULT_PROTECTION_VALS).
${ALLOW_IMPLICIT_CONFIRM}                         ${False}
${ALLOW_CERT_CONF}                                ${True}

# Keys: the PBMAC1 exchange certifies an ML-DSA key and nothing else, and the ML-KEM exchange an ML-KEM one.
${DEFAULT_ALGORITHM}                              ml-dsa-65
${DEFAULT_KEY_LENGTH}                             2048
${DEFAULT_ECC_CURVE}                              secp256r1
${DEFAULT_PQ_SIG_ALGORITHM}                       ml-dsa-65
${DEFAULT_PQ_SIG_ALG}                             ml-dsa-65
${DEFAULT_ML_DSA_ALG}                             ml-dsa-65
${DEFAULT_PQ_KEM_ALGORITHM}                       ml-kem-768
${DEFAULT_ML_KEM_ALG}                             ml-kem-768
${DEFAULT_KEY_ENCIPHERMENT_ALG}                   ml-kem-768
${DEFAULT_KEY_AGREEMENT_ALG}                      x25519
${DEFAULT_KGA_ALGORITHM}                          ml-dsa-65
${DEFAULT_TRAD_ALG}                               ecdsa
${ALLOWED_ALGORITHM}                              ml-dsa-44,ml-dsa-65,ml-dsa-87
${ALLOW_ISSUING_OF_CA_CERTS}                      ${False}
${ALLOW_CMP_EKU_EXTENSION}                        ${False}
${ALLOW_IR_SAME_KEY}                              ${False}
${ALLOW_KUR_SAME_KEY}                             ${False}
${LARGE_KEY_SIZE}                                 ${None}

# What /ca's CA does not implement: central key generation, revocation, support messages, nested messages and
# trusted PKI management entities other than itself.
${ALLOW_KGA}                                      ${False}
${ALLOW_KGA_RAW_KEYS}                             ${False}
${ALLOW_SUPPORT_MESSAGES}                         ${False}
${ALLOW_CRL_CHECK}                                ${False}
${REVOCATION_STRICT_CHECK}                        ${False}
${REVOKE_CERT_ON_ERROR}                           ${False}
${REVOKE_CERT_ON_LATE_CONFIRMATION}               ${False}
${REVOKED_WAIT_TIME}                              1s
${UPDATE_WAIT_TIME}                               1s
${WAIT_UNTIL_UPDATED_CONFIRMATION_IS_EXPIRED}     1s
${ALLOW_UNPROTECTED_INNER_MESSAGE}                ${False}
${EXAMPLES_KUR_GEN}                               10
${GATHER_NONCES_FROM_MSG_BODIES}                  ip,cp,kup,rp,error
${ENC_CERT_PASSWORD}                              ${None}
${ENC_CERT_EE_KEY}                                ${None}
${CRL_FILEPATH}                                   ${None}
${CRL_CERT_IDP}                                   ${None}
${OLD_ROOT_CERT}                                  ${None}
${CERT_PROFILE}                                   ${None}
${DSA_KEY}                                        ${None}
${DSA_KEY_PASSWORD}                               ${None}
${DSA_CERT}                                       ${None}
${DEVICE_CERT_CHAIN}                              ${None}
${DEVICE_KEY}                                     ${None}
${DEVICE_KEY_PASSWORD}                            ${None}
${DEVICE_CERT}                                    ${None}
${OTHER_TRUSTED_PKI_KEY}                          ${None}
${OTHER_TRUSTED_PKI_CERT}                         ${None}
${RA_CERT_CHAIN_DIR}                              ${None}
${RA_CERT_CHAIN_PATH}                             ${None}
${RR_CERT_FOR_TRUSTED}                            ${None}
${TRUSTED_CA_CERT}                                ${None}
${TRUSTED_CA_KEY}                                 ${None}
${TRUSTED_CA_KEY_PASSWORD}                        ${None}
${TRUSTED_CA_DIR}                                 ${None}
${CA_RSA_ENCR_CERT}                               ${None}
${CA_X25519_CERT}                                 ${None}
${CA_X448_CERT}                                   ${None}
${CA_ECC_CERT}                                    ${None}
${CA_HYBRID_KEM_CERT}                             ${None}
${CA_KEM_CERT}                                    ${None}
${UPDATED_CERT}                                   ${None}
${UPDATED_KEY}                                    ${None}
${COMPOSITE_KEM_KEY}                              ${None}
${COMPOSITE_KEM_CERT}                             ${None}
${REVOKED_COMP_KEM_KEY}                           ${None}
${REVOKED_COMP_KEM_CERT}                          ${None}
${COMPOSITE_KEY}                                  ${None}
${COMPOSITE_CERT}                                 ${None}
${REVOKED_COMP_KEY}                               ${None}
${REVOKED_COMP_CERT}                              ${None}
${UPDATED_COMP_KEY}                               ${None}
${UPDATED_COMP_CERT}                              ${None}
${CHAM_KEY1}                                      ${None}
${CHAM_KEY2}                                      ${None}
${CHAMELEON_CERT}                                 ${None}
${RELATED_CERT}                                   ${None}
${RELATED_KEY}                                    ${None}
${RELATED_CERT_SEC}                               ${None}
${RELATED_KEY_SEC}                                ${None}
