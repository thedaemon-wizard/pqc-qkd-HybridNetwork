*** Settings ***
Documentation       /ca's ML-KEM exchange, which no test of the suite sends: a cr for an ML-KEM-768 key by the indirect
...                 method (RFC 9810 section 5.2.8.3.2), signed with the certificate the suite's setup was issued,
...                 the certificate decrypted from the cp's EnvelopedData (RFC 9629, RFC 9936) with the suite's own
...                 KEMRecipientInfo code, and confirmed. Written for the testbed with the suite's keywords, as the
...                 suite's readme invites; tools/cmp-test-suite/run_suite.py copies it into the suite's directory
...                 tests_pqcqkd_lab, so that its paths are the suite's own (checklist row 4.4h.108).

Resource            ../resources/keywords.resource
Library             Collections
Library             ../resources/utils.py
Library             ../resources/asn1utils.py
Library             ../resources/cmputils.py
Library             ../resources/keyutils.py
Library             ../resources/certutils.py
Library             ../resources/protectionutils.py
Library             ../resources/checkutils.py
Library             ../resources/extra_issuing_logic.py
Library             ../pq_logic/pq_verify_logic.py

Test Tags           pqcqkd-lab    kem    cr

Suite Setup         Set Up Test Suite


*** Test Cases ***
CA Issues An ML-KEM-768 Certificate By The Indirect Method To A CR Signed With A Certificate It Issued
    [Documentation]    A cr for a new ML-KEM-768 key, proof of possession by keyEncipherment encrCert, signed with
    ...    the suite's certificate. The CA answers with a cp it signs, the certificate in an EnvelopedData to the new
    ...    key; the suite verifies the signature (ML-DSA or a composite of RFC 10073, with its keyword for both, Verify
    ...    Hybrid PKIMessage Protection), opens the envelope with the new key, checks the certificate's key
    ...    usage and confirms it, and the CA answers the certConf with a pkiconf it signs. The envelope is opened
    ...    without the suite's check of its rid, which the next test makes (RFC 9810 section 5.2.8.3.2: the client
    ...    MAY ignore it).
    ${key}    ${response}=    Ask For An ML-KEM-768 Certificate
    PKIMessage Body Type Must Be    ${response}    cp
    PKIStatus Must Be    ${response}    accepted
    Verify Hybrid PKIMessage Protection    ${response}
    ${cert}=    Get EncCert From PKIMessage    ${response}    ee_private_key=${key}    exclude_rid_check=True
    Validate Migration Certificate KeyUsage    ${cert}
    ${cert_conf}=    Build Cert Conf From Resp    ${response}    cert=${cert}    recipient=${RECIPIENT}
    ...    exclude_fields=sender,senderKID
    ${protected_cert_conf}=    Protect PKIMessage    ${cert_conf}    signature    private_key=${ISSUED_KEY}
    ...    cert=${ISSUED_CERT}
    ${pki_conf}=    Exchange PKIMessage    ${protected_cert_conf}
    PKIMessage Body Type Must Be    ${pki_conf}    pkiconf
    Verify Hybrid PKIMessage Protection    ${pki_conf}

The Suite's KEM Check Of A cp Holds Its rid To The Key Identifier It Derives Itself
    [Documentation]    The same cp read with Validate EncrCert For KEM, the keyword the suite's own KEM tests read
    ...    an encrypted certificate with: it compares the KEMRecipientInfo's subjectKeyIdentifier with the one it
    ...    derives from the key, the SHA-1 of the first of the two example methods RFC 5280 gives for it.
    ${key}    ${response}=    Ask For An ML-KEM-768 Certificate
    PKIMessage Body Type Must Be    ${response}    cp
    Validate EncrCert For KEM    ${response}    ${key}

CA Refuses A CR For An ML-KEM-768 Key Whose Signature Does Not Verify
    [Documentation]    The same cr with its protection broken by the suite. The CA's check of the signature fails,
    ...    and it answers with an error message it signs, badMessageCheck.
    ${key}    ${response}=    Ask For An ML-KEM-768 Certificate    bad_message_check=True
    PKIMessage Body Type Must Be    ${response}    error
    PKIStatusInfo Failinfo Bit Must Be    ${response}    failinfo=badMessageCheck
    Verify Hybrid PKIMessage Protection    ${response}

The Suite's Keyword For Confirming An Encrypted Certificate
    [Documentation]    A cp confirmed with Confirm EncrCert Certificate If Needed, the suite's keyword for confirming
    ...    an encrypted certificate, told to leave the rid alone as the first test does.
    ${key}    ${response}=    Ask For An ML-KEM-768 Certificate
    PKIMessage Body Type Must Be    ${response}    cp
    ${cert}=    Confirm EncrCert Certificate If Needed    ${response}    ${key}    exclude_rid_check=${True}
    ...    url=${CA_CMP_URL}


*** Keywords ***
Ask For An ML-KEM-768 Certificate
    [Documentation]    Send a cr for a new ML-KEM-768 key, signed with the suite's certificate, and return the key and
    ...    the CA's answer.
    [Arguments]    ${bad_message_check}=False
    ${key}=    Generate Key    ml-kem-768
    ${cert_req_msg}=    Prepare CertReqMsg    ${key}    common_name=${DEFAULT_X509NAME}
    ${cr}=    Build Cr From Key    ${key}    cert_req_msg=${cert_req_msg}    recipient=${RECIPIENT}
    ...    exclude_fields=sender,senderKID
    ${protected_cr}=    Protect PKIMessage    ${cr}    signature    private_key=${ISSUED_KEY}    cert=${ISSUED_CERT}
    ...    bad_message_check=${bad_message_check}
    ${response}=    Exchange PKIMessage    ${protected_cr}
    RETURN    ${key}    ${response}
