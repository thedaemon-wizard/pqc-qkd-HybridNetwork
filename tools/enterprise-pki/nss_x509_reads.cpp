// What NSS 3.134's libraries say of one hierarchy /ca makes, for tools/enterprise-pki/nss_x509_agrees.py (checklist
// row 4.4h.65): mozilla::pkix's path, a request's signature as certutil checks it, and the issuing CA's CRL as crlutil
// checks one before it imports it.
//
// Usage: nss_x509_reads path SECONDS ROOT INTERMEDIATE ISSUING END_ENTITY
//        nss_x509_reads request REQUEST
//        nss_x509_reads crl SECONDS ISSUING CRL
//
// Every file is DER.
//
// path: mozilla::pkix (lib/mozpkix, the path builder Firefox uses; NSS's command-line tools use NSS's other two
// verifiers instead) builds the path from the end entity by BuildCertChain, at SECONDS since the epoch. The root is the
// only trust anchor, and the root, the intermediate and the issuing CA are the only certificates it may find as issuers.
// The end entity is asked for what vfychain's usage 1 (SSL server) asks of it: digitalSignature where it has a key
// usage extension, id-kp-serverAuth where it has an extended key usage extension. Every ML-DSA parameter set is
// acceptable. mozilla::pkix has no CRL code and leaves revocation to its TrustDomain, and this one finds nothing revoked:
// the CRLs are crlutil's and vfychain's, in nss_x509_agrees.py. It prints "Success" or the name of the Result.
//
// request: the request's signature under the key it carries, by CERT_VerifySignedDataWithPublicKeyInfo over the
// request's certificationRequestInfo, as certutil's GetCertRequest checks each request it reads. It prints "ok" or
// the name of NSS's error.
//
// crl: the checks PK11_ImportCRL makes before crlutil -I stores a CRL, made here at SECONDS since the epoch: the CRL's
// issuer is the issuing CA's subject, the issuing CA may sign CRLs (CERT_CheckCertUsage with KU_CRL_SIGN), and the
// CRL's signature verifies under its key while the CA is valid (CERT_VerifySignedData). PK11_ImportCRL makes them at
// the clock's time, at which the issuing CAs /ca makes for CI expire on 2027-05-28. Then NSS's own reading of the
// CRL's times (SEC_CheckCrlTimes, thisUpdate and nextUpdate with NSS's slack). It prints "issuer ok, cRLSign ok,
// signature ok, times valid", each part naming NSS's error, or the CRL's times as SEC_CheckCrlTimes reads them, where
// it is not ok.
//
// It exits 0 once it has printed its answer, and 2 if it could not ask.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "cert.h"
#include "certdb.h"
#include "nss.h"
#include "prerror.h"
#include "secasn1.h"
#include "secport.h"

#include "mozpkix/pkix.h"
#include "mozpkix/pkixnss.h"

using namespace mozilla::pkix;

namespace {

std::vector<uint8_t> ReadAll(const char* path) {
  std::ifstream in(path, std::ios::binary);
  return std::vector<uint8_t>(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

class HierarchyTrustDomain final : public TrustDomain {
 public:
  HierarchyTrustDomain(Input root, const std::vector<Input>& candidates) : mRoot(root), mCandidates(candidates) {}

  Result GetCertTrust(EndEntityOrCA, const CertPolicyId&, Input candidateCertDER, TrustLevel& trustLevel) override {
    trustLevel = InputsAreEqual(candidateCertDER, mRoot) ? TrustLevel::TrustAnchor : TrustLevel::InheritsTrust;
    return Success;
  }

  Result FindIssuer(Input, IssuerChecker& checker, Time) override {
    for (const Input& candidate : mCandidates) {
      bool keepGoing = true;
      Result rv = checker.Check(candidate, nullptr, keepGoing);
      if (rv != Success) {
        return rv;
      }
      if (!keepGoing) {
        break;
      }
    }
    return Success;
  }

  Result IsChainValid(const DERArray&, Time, const CertPolicyId&) override { return Success; }

  Result CheckRevocation(EndEntityOrCA, const CertID&, Time, Duration, const Input*, const Input*) override {
    return Success;
  }

  Result CheckSignatureDigestAlgorithm(DigestAlgorithm, EndEntityOrCA, Time) override { return Success; }

  Result CheckRSAPublicKeyModulusSizeInBits(EndEntityOrCA, unsigned int) override { return Success; }

  Result VerifyRSAPKCS1SignedData(Input data, DigestAlgorithm digestAlgorithm, Input signature,
                                  Input subjectPublicKeyInfo) override {
    return VerifyRSAPKCS1SignedDataNSS(data, digestAlgorithm, signature, subjectPublicKeyInfo, nullptr);
  }

  Result VerifyRSAPSSSignedData(Input data, DigestAlgorithm digestAlgorithm, Input signature,
                                Input subjectPublicKeyInfo) override {
    return VerifyRSAPSSSignedDataNSS(data, digestAlgorithm, signature, subjectPublicKeyInfo, nullptr);
  }

  Result CheckECDSACurveIsAcceptable(EndEntityOrCA, NamedCurve) override { return Success; }

  Result VerifyECDSASignedData(Input data, DigestAlgorithm digestAlgorithm, Input signature,
                               Input subjectPublicKeyInfo) override {
    return VerifyECDSASignedDataNSS(data, digestAlgorithm, signature, subjectPublicKeyInfo, nullptr);
  }

  Result CheckMLDSAParameterSetIsAcceptable(EndEntityOrCA, MLDSAParameterSet) override { return Success; }

  Result VerifyMLDSASignedData(Input data, MLDSAParameterSet parameterSet, Input signature,
                               Input subjectPublicKeyInfo) override {
    return VerifyMLDSASignedDataNSS(data, parameterSet, signature, subjectPublicKeyInfo, nullptr);
  }

  Result CheckValidityIsAcceptable(Time, Time, EndEntityOrCA, KeyPurposeId) override { return Success; }

  void NoteAuxiliaryExtension(AuxiliaryExtension, Input) override {}

  Result DigestBuf(Input item, DigestAlgorithm digestAlg, uint8_t* digestBuf, size_t digestBufLen) override {
    return DigestBufNSS(item, digestAlg, digestBuf, digestBufLen);
  }

 private:
  Input mRoot;
  std::vector<Input> mCandidates;
};

int Path(const char* seconds, char** files) {
  std::vector<std::vector<uint8_t>> der;
  for (int i = 0; i < 4; i++) {
    der.push_back(ReadAll(files[i]));
    if (der.back().empty()) {
      std::fprintf(stderr, "cannot read %s\n", files[i]);
      return 2;
    }
  }
  std::vector<Input> input(4);
  for (int i = 0; i < 4; i++) {
    if (input[i].Init(der[i].data(), der[i].size()) != Success) {
      std::fprintf(stderr, "%s is too long for mozilla::pkix's Input\n", files[i]);
      return 2;
    }
  }
  HierarchyTrustDomain trustDomain(input[0], {input[0], input[1], input[2]});
  Result rv = BuildCertChain(trustDomain, input[3], TimeFromEpochInSeconds(std::strtoull(seconds, nullptr, 10)),
                             EndEntityOrCA::MustBeEndEntity, KeyUsage::digitalSignature, KeyPurposeId::id_kp_serverAuth,
                             CertPolicyId::anyPolicy, nullptr);
  const char* name = MapResultToName(rv);
  if (name && std::strncmp(name, "Result::", 8) == 0) {
    name += 8;
  }
  std::printf("%s\n", name ? name : "an unknown Result");
  return 0;
}

int Request(const char* file) {
  std::vector<uint8_t> der = ReadAll(file);
  if (der.empty()) {
    std::fprintf(stderr, "cannot read %s\n", file);
    return 2;
  }
  PLArenaPool* arena = PORT_NewArena(DER_DEFAULT_CHUNKSIZE);
  if (!arena) {
    return 2;
  }
  SECItem item = {siBuffer, der.data(), static_cast<unsigned int>(der.size())};
  CERTSignedData signedData;
  std::memset(&signedData, 0, sizeof(signedData));
  CERTCertificateRequest request;
  std::memset(&request, 0, sizeof(request));
  SECStatus rv = SEC_ASN1DecodeItem(arena, &signedData, SEC_ASN1_GET(CERT_SignedDataTemplate), &item);
  if (rv == SECSuccess) {
    rv = SEC_ASN1DecodeItem(arena, &request, SEC_ASN1_GET(CERT_CertificateRequestTemplate), &signedData.data);
  }
  if (rv == SECSuccess) {
    rv = CERT_VerifySignedDataWithPublicKeyInfo(&signedData, &request.subjectPublicKeyInfo, nullptr);
  }
  const char* name = rv == SECSuccess ? "ok" : PR_ErrorToName(PORT_GetError());
  std::printf("%s\n", name ? name : "an unnamed error");
  PORT_FreeArena(arena, PR_FALSE);
  return 0;
}

std::string Outcome(SECStatus rv) {
  if (rv == SECSuccess) {
    return "ok";
  }
  const char* name = PR_ErrorToName(PORT_GetError());
  return name ? name : "an unnamed error";
}

int Crl(const char* seconds, const char* issuingFile, const char* crlFile) {
  std::vector<uint8_t> caDer = ReadAll(issuingFile);
  std::vector<uint8_t> crlDer = ReadAll(crlFile);
  if (caDer.empty() || crlDer.empty()) {
    std::fprintf(stderr, "cannot read %s or %s\n", issuingFile, crlFile);
    return 2;
  }
  SECItem caItem = {siBuffer, caDer.data(), static_cast<unsigned int>(caDer.size())};
  SECItem crlItem = {siBuffer, crlDer.data(), static_cast<unsigned int>(crlDer.size())};
  CERTCertificate* ca = CERT_NewTempCertificate(CERT_GetDefaultCertDB(), &caItem, nullptr, PR_FALSE, PR_TRUE);
  CERTSignedCrl* crl = ca ? CERT_DecodeDERCrl(nullptr, &crlItem, SEC_CRL_TYPE) : nullptr;
  if (!ca || !crl) {
    std::fprintf(stderr, "NSS cannot decode %s: %s\n", ca ? crlFile : issuingFile, PR_ErrorToName(PORT_GetError()));
    if (ca) {
      CERT_DestroyCertificate(ca);
    }
    return 2;
  }
  PRTime at = static_cast<PRTime>(std::strtoll(seconds, nullptr, 10)) * PR_USEC_PER_SEC;
  std::string issuer = SECITEM_ItemsAreEqual(&crl->crl.derName, &ca->derSubject) ? "ok" : "SEC_ERROR_UNKNOWN_ISSUER";
  std::string usage = Outcome(CERT_CheckCertUsage(ca, KU_CRL_SIGN));
  std::string signature = Outcome(CERT_VerifySignedData(&crl->signatureWrap, ca, at, nullptr));
  SECCertTimeValidity validity = SEC_CheckCrlTimes(&crl->crl, at);
  const char* times = validity == secCertTimeValid        ? "valid"
                      : validity == secCertTimeExpired     ? "expired"
                      : validity == secCertTimeNotValidYet ? "not yet valid"
                                                           : "undetermined";
  std::printf("issuer %s, cRLSign %s, signature %s, times %s\n", issuer.c_str(), usage.c_str(), signature.c_str(), times);
  SEC_DestroyCrl(crl);
  CERT_DestroyCertificate(ca);
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  bool path = argc == 7 && std::strcmp(argv[1], "path") == 0;
  bool request = argc == 3 && std::strcmp(argv[1], "request") == 0;
  bool crl = argc == 5 && std::strcmp(argv[1], "crl") == 0;
  if (!path && !request && !crl) {
    std::fprintf(stderr, "usage: nss_x509_reads path SECONDS ROOT INTERMEDIATE ISSUING END_ENTITY\n"
                         "       nss_x509_reads request REQUEST\n"
                         "       nss_x509_reads crl SECONDS ISSUING CRL\n");
    return 2;
  }
  if (NSS_NoDB_Init(nullptr) != SECSuccess) {
    std::fprintf(stderr, "NSS_NoDB_Init: %s\n", PR_ErrorToName(PORT_GetError()));
    return 2;
  }
  int rc = path ? Path(argv[2], argv + 3) : request ? Request(argv[2]) : Crl(argv[2], argv[3], argv[4]);
  NSS_Shutdown();
  return rc;
}
