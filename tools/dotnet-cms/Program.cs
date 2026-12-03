// .NET 11 checks what /ca makes (CI job enterprise-pki, checklist row 4.4h.51).
//
//   dotnet run --project tools/dotnet-cms -- <PKI_EXPORT_DIR>/enterprise-pki <SEALED_DIR>
//
// The directory is what services/webui-frontend/src/lib/pki/enterprisePkiExport.test.ts writes.
//
// 1. For each CMP exchange of cmp/cases.tsv that got to a cp, EnvelopedCms decodes the certificate's EnvelopedData
//    (-envelope.der: a KEMRecipientInfo with ML-KEM-512, -768 or -1024, HKDF with SHA-256 and AES key wrap, RFC 9936)
//    and decrypts it with the end entity's ML-KEM private key in its seed form (-ee-kem.der, RFC 9935) through
//    EnvelopedCms.Decrypt(KemRecipientInfo, MLKem). Where the end entity recovered a certificate, what .NET opens must
//    be that certificate, byte for byte. A changed KEM ciphertext and a changed wrapped key must be refused; /ca's other
//    breakages leave the envelope as it was, so it opens. These are the expectations OpenSSL 4.1.1's cms is held to
//    (tools/enterprise-pki/openssl41_cms_agrees.py). RFC 9936 Appendix C's example is an AuthEnvelopedData, which
//    EnvelopedCms does not read, so it is left to OpenSSL.
// 2. For each of RFC 10073 Appendix E's 21 samples (appendix-e/), .NET imports the self-signed certificate's public
//    key -- MLDsa for the three ML-DSA samples, CompositeMLDsa (experimental in .NET 11) for the 18 composites -- and
//    must verify s over m without a context and sWithContext with the appendix's context, and neither under the other's.
//    A composite .NET reports as not supported on this platform is named, not failed: on Linux its CompositeMLDsa has
//    no composite with Ed25519, Ed448 or a brainpool curve.
//
// 4. The three envelopes of may/, which /ca makes with KDFs and key wraps RFC 9936 section 2.1 lets an implementation
//    support beside the mandatory ones: .NET must open the one with AES key wrap to its content (HKDF-SHA512), and it
//    does not read AES key wrap with padding (RFC 5649), which its KEMRecipientInfo code does not list, so the two with it
//    are named as not read rather than failed.
// 3. For the three good exchanges whose issuing CA is ML-DSA-65 (ML-KEM-512, -768 and -1024), EnvelopedCms seals a short
//    message to the end entity's ML-KEM certificate /ca issued (-certificate.pem), its recipient named by the subject
//    key identifier, and writes <label>.der into SEALED_DIR, for src/lib/pki/cmsFromDotnet.test.ts to open with the end
//    entity's key in the page's code.
//
// It prints one line per disagreement and a summary per part, and exits 1 on any disagreement or nothing checked.

using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

if (args.Length != 2)
{
    Console.Error.WriteLine("usage: DotnetCms <PKI_EXPORT_DIR>/enterprise-pki <SEALED_DIR>");
    return 2;
}
string dir = args[0], sealedDir = args[1];
int problems = 0;
void Fail(string label, string what)
{
    problems++;
    Console.WriteLine($"FAIL {label}: {what}");
}

static byte[] PemBody(string path)
{
    string[] lines = File.ReadAllLines(path);
    return Convert.FromBase64String(string.Concat(lines.Where(l => !l.StartsWith("-----"))));
}

string version = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription;

// --- 1. the envelopes ---------------------------------------------------------------------------------------------
var refusedBreakages = new HashSet<string> { "kem-ciphertext", "wrapped-key" };
int toCertificate = 0, moreOpen = 0, refused = 0;
string cmp = Path.Combine(dir, "cmp");
foreach (string line in File.ReadAllLines(Path.Combine(cmp, "cases.tsv")))
{
    if (line.Length == 0) continue;
    string[] f = line.Split('\t');
    string label = f[0], broken = f[1];
    string envelopePath = Path.Combine(cmp, $"{label}-envelope.der");
    if (!File.Exists(envelopePath)) continue;
    using MLKem key = MLKem.ImportPkcs8PrivateKey(File.ReadAllBytes(Path.Combine(cmp, $"{label}-ee-kem.der")));
    var envelope = new EnvelopedCms();
    envelope.Decode(File.ReadAllBytes(envelopePath));
    var kem = envelope.RecipientInfos.OfType<KemRecipientInfo>().ToList();
    if (kem.Count != 1)
    {
        Fail(label, $"{kem.Count} KEMRecipientInfos, one expected");
        continue;
    }
    string? error = null;
    try
    {
        envelope.Decrypt(kem[0], key);
    }
    catch (CryptographicException e)
    {
        // The type is what a FAIL line names; the message comes from OpenSSL and changes with its version.
        error = nameof(CryptographicException);
        Console.WriteLine($"  {label}: {e.Message}");
    }
    if (refusedBreakages.Contains(broken))
    {
        if (error is null) Fail(label, "opened, but /ca broke the envelope");
        else refused++;
        continue;
    }
    if (error is not null)
    {
        Fail(label, $"does not open: {error}");
        continue;
    }
    string certificatePath = Path.Combine(cmp, $"{label}-certificate.pem");
    if (File.Exists(certificatePath))
    {
        if (envelope.ContentInfo.Content.AsSpan().SequenceEqual(PemBody(certificatePath))) toCertificate++;
        else Fail(label, "opens to something other than the certificate the end entity recovered");
    }
    else
    {
        moreOpen++;
    }
}
if (toCertificate + moreOpen + refused == 0) Fail("envelopes", "none checked");

// --- 2. RFC 10073 Appendix E ---------------------------------------------------------------------------------------
string appendix = Path.Combine(dir, "appendix-e");
byte[] m = File.ReadAllBytes(Path.Combine(appendix, "m.bin"));
byte[] ctx = File.ReadAllBytes(Path.Combine(appendix, "ctx.bin"));
int verifiedMlDsa = 0, verifiedComposite = 0;
var unsupported = new List<string>();
// id-ml-dsa-44, -65 and -87 (RFC 9881): the three samples that are ML-DSA alone.
var mlDsaOids = new HashSet<string> { "2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.19" };
void Check(string tcId, Func<byte[], byte[], byte[]?, bool> verify)
{
    byte[] s = File.ReadAllBytes(Path.Combine(appendix, $"{tcId}.s"));
    byte[] sCtx = File.ReadAllBytes(Path.Combine(appendix, $"{tcId}.s-ctx"));
    bool plain = verify(m, s, null);
    bool withContext = verify(m, sCtx, ctx);
    bool crossed = verify(m, s, ctx) || verify(m, sCtx, null);
    if (!(plain && withContext && !crossed))
        Fail($"Appendix E {tcId}", $"s over m {plain}, sWithContext under ctx {withContext}, one under the other's context {crossed}");
}
foreach (string tcId in File.ReadAllLines(Path.Combine(appendix, "samples.tsv")).Where(l => l.Length > 0))
{
    using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(PemBody(Path.Combine(appendix, $"{tcId}.pem")));
    byte[] spki = certificate.PublicKey.ExportSubjectPublicKeyInfo();
    int before = problems;
    if (mlDsaOids.Contains(certificate.PublicKey.Oid.Value!))
    {
        using MLDsa key = MLDsa.ImportSubjectPublicKeyInfo(spki);
        Check(tcId, (data, sig, context) => key.VerifyData(data, sig, context));
        if (problems == before) verifiedMlDsa++;
        continue;
    }
    CompositeMLDsa composite;
    try
    {
        composite = CompositeMLDsa.ImportSubjectPublicKeyInfo(spki);
    }
    catch (CryptographicException e) when (e.Message.Contains("not supported on this platform"))
    {
        unsupported.Add(tcId);
        continue;
    }
    using (composite)
    {
        Check(tcId, (data, sig, context) => composite.VerifyData(data, sig, context));
        if (problems == before) verifiedComposite++;
    }
}

// --- 4. the envelopes /ca makes with the optional KDFs and wraps --------------------------------------------------
int optionalOpen = 0;
var optionalNotRead = new List<string>();
string may = Path.Combine(dir, "may");
foreach (string line in File.ReadAllLines(Path.Combine(may, "cases.tsv")).Where(l => l.Length > 0))
{
    string[] f = line.Split('\t');
    string name = f[0], kdf = f[1], wrap = f[2];
    bool padded = wrap is "2.16.840.1.101.3.4.1.8" or "2.16.840.1.101.3.4.1.48";
    using MLKem key = MLKem.ImportPkcs8PrivateKey(File.ReadAllBytes(Path.Combine(may, $"{name}-key.der")));
    var envelope = new EnvelopedCms();
    envelope.Decode(File.ReadAllBytes(Path.Combine(may, $"{name}.der")));
    try
    {
        envelope.Decrypt(envelope.RecipientInfos.OfType<KemRecipientInfo>().Single(), key);
    }
    catch (CryptographicException e)
    {
        Console.WriteLine($"  may/{name}: {e.Message}");
        if (padded) optionalNotRead.Add($"{name} (HKDF-{kdf}, AES key wrap with padding)");
        else Fail($"may/{name}", $"does not open: {nameof(CryptographicException)}");
        continue;
    }
    if (padded) Fail($"may/{name}", "opens, though .NET was not expected to read AES key wrap with padding");
    else if (envelope.ContentInfo.Content.AsSpan().SequenceEqual(File.ReadAllBytes(Path.Combine(may, $"{name}.txt")))) optionalOpen++;
    else Fail($"may/{name}", "opens to other content");
}

// --- 3. sealed for the page ---------------------------------------------------------------------------------------
int sealedCount = 0;
Directory.CreateDirectory(sealedDir);
foreach (string set in new[] { "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024" })
{
    string label = $"ml-dsa-{set}";
    using X509Certificate2 recipientCertificate = X509CertificateLoader.LoadCertificate(PemBody(Path.Combine(cmp, $"{label}-certificate.pem")));
    var envelope = new EnvelopedCms(new ContentInfo(System.Text.Encoding.UTF8.GetBytes($"sealed by .NET 11 to {label}")));
    envelope.Encrypt(new CmsRecipient(SubjectIdentifierType.SubjectKeyIdentifier, recipientCertificate));
    File.WriteAllBytes(Path.Combine(sealedDir, $"{label}.der"), envelope.Encode());
    sealedCount++;
}

if (problems == 0)
{
    Console.WriteLine($"{version}'s EnvelopedCms agrees with /ca's envelopes: {toCertificate} open to the certificate /ca's end entity recovered, "
        + $"{moreOpen} more open (broken outside the envelope), {refused} refused (a changed KEM ciphertext, a changed wrapped key)");
    Console.WriteLine($"{version} verifies RFC 10073 Appendix E's samples with and without the context: {verifiedMlDsa} with MLDsa, "
        + $"{verifiedComposite} composites with CompositeMLDsa; {unsupported.Count} composites not supported on this platform"
        + (unsupported.Count > 0 ? ": " + string.Join(", ", unsupported) : ""));
    Console.WriteLine($"{version}'s EnvelopedCms opens {optionalOpen} of the envelopes /ca made with an optional KDF and AES key wrap; "
        + $"{optionalNotRead.Count} with AES key wrap with padding it does not read: {string.Join(", ", optionalNotRead)}");
    Console.WriteLine($"{version}'s EnvelopedCms sealed {sealedCount} messages to /ca's ML-KEM certificates");
}
return problems == 0 ? 0 : 1;
