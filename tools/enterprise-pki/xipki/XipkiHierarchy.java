// XiPKI 6.7.2's CA engine, started in one Java process, makes hierarchies of /ca's shape and its issuing CA's CRLs,
// for /ca's checks and Bouncy Castle 1.87 to read in the CI job enterprise-pki (VERIFICATION_CHECKLIST row 4.4h.88).
// It drives org.xipki.ca.server.mgmt.CaManagerImpl from ca-server-6.7.2.jar, the class the ca.war servlet starts, with
// an embedded H2 file database and no Tomcat and no network; tools/enterprise-pki/xipki/xipki_hierarchy.sh builds the
// work tree it reads. CaManagerImpl is not a documented interface: this is pinned to v6.7.2. Nothing of XiPKI is
// copied into this repository, built into an image or the bundle.
//
// Usage: java -DXIPKI_BASE=<work>/xipki -cp <jars> XipkiHierarchy.java <out dir> <name>:<root>,<int>,<iss>,<ee> ...
//   each <...> a XiPKI keyspec (MLDSA87, MLDSA65-P384, ...). Writes <out>/<name>/0-root.pem ... crl-revoked.pem.
//   "--sweep=<name>:<spec>,<spec>,..." issues one end entity per spec from that hierarchy's issuing CA into
//   <out>/<name>/sweep-<spec>.pem; "--kem=<name>:<profile>,..." has the issuing CA make an ML-KEM key pair and its
//   certificate under each profile, into <out>/<name>/sweep-kem-<profile>.pem. Any issuance that fails ends the run
//   with exit 1; a full run ends with one line saying what it made.

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder;
import org.xipki.ca.api.CaUris;
import org.xipki.ca.api.NameId;
import org.xipki.ca.api.mgmt.CaStatus;
import org.xipki.ca.api.mgmt.CrlControl;
import org.xipki.ca.api.mgmt.Permissions;
import org.xipki.ca.api.mgmt.entry.BaseCaInfo;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.api.profile.CertprofileFactory;
import org.xipki.ca.api.profile.ctrl.ValidityMode;
import org.xipki.ca.server.CaServerConf;
import org.xipki.ca.server.CertPublisherFactoryRegister;
import org.xipki.ca.server.CertprofileFactoryRegister;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.security.KeySpec;
import org.xipki.security.Securities;
import org.xipki.security.pkcs12.KeystoreGenerationParameters;
import org.xipki.security.pkix.CrlReason;
import org.xipki.security.pkix.X509Cert;
import org.xipki.security.sign.ConcurrentSigner;
import org.xipki.security.sign.Signer;
import org.xipki.security.sign.SignerConf;
import org.xipki.security.util.KeyUtil;
import org.xipki.util.conf.ConfPairs;
import org.xipki.util.conf.ConfigurableProperties;
import org.xipki.util.datasource.DataSourceFactory;
import org.xipki.util.datasource.DataSourceWrapper;
import org.xipki.util.datasource.ScriptRunner;
import org.xipki.util.extra.audit.Audits;
import org.xipki.util.extra.misc.PemEncoder;
import org.xipki.util.extra.type.Validity;
import org.xipki.util.io.XipkiBaseDir;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class XipkiHierarchy {

  // The keystores' password, made for each run; the keystores are thrown away with the run's work tree.
  static final String PWD = new java.math.BigInteger(128, new SecureRandom()).toString(36);
  static Securities securities;
  static CaManagerImpl mgr;
  static Path base;
  static Path keys;
  static final java.util.List<String> eeProfiles = new java.util.ArrayList<>();
  static int hierarchies;
  static int swept;
  static int kems;
  static int failed;

  public static void main(String[] args) {
    try {
      run(args);
    } catch (Throwable t) {
      t.printStackTrace();
      System.exit(1); // the CA system leaves non-daemon threads
    }
  }

  static void run(String[] args) throws Exception {
    long t0 = System.nanoTime();
    XipkiBaseDir.init();
    base = Path.of(XipkiBaseDir.basedir());
    Path out = Path.of(args[0]);
    keys = base.resolve("keys");
    Files.createDirectories(keys);

    // 1. The two databases (embedded H2 files), from XiPKI's own h2 scripts.
    for (String db : new String[] {"ca", "caconf"}) {
      ConfigurableProperties props = new ConfigurableProperties();
      try (InputStream is = Files.newInputStream(base.resolve("etc/ca/database/" + db + "-db.properties"))) {
        props.load(is);
      }
      try (DataSourceWrapper ds = new DataSourceFactory().createDataSource(db, props)) {
        ScriptRunner.runScript(ds, base.resolve("sql/" + db + "-init.h2.sql").toString(),
            base.resolve("logs/" + db + "-init.log"), base.resolve("logs/" + db + "-init-error.log"));
      }
    }

    // 2. The CA system, as org.xipki.ca.server.servlet.CaHttpFilter starts it, minus the HTTP parts.
    CaServerConf conf = CaServerConf.readConfFromFile(base.resolve("etc/ca/ca.json").toString());
    securities = new Securities();
    securities.init(conf.security());
    Audits.init("noop", new ConfPairs());
    mgr = new CaManagerImpl();
    mgr.setSecurityFactory(securities.securityFactory());
    mgr.setP11CryptServiceFactory(securities.p11CryptServiceFactory());
    CertprofileFactoryRegister profiles = new CertprofileFactoryRegister();
    profiles.registFactory((CertprofileFactory) Class.forName(
        "org.xipki.ca.certprofile.xijson.CertprofileFactoryImpl").getDeclaredConstructor().newInstance());
    mgr.setCertprofileFactoryRegister(profiles);
    mgr.setKeyPairGeneratorFactories(new HashSet<>());
    mgr.setCertPublisherFactoryRegister(new CertPublisherFactoryRegister());
    mgr.setCaServerConf(conf);
    mgr.startCaSystem();
    System.out.printf("CA system started in %.1f s%n", (System.nanoTime() - t0) / 1e9);

    try (var fs = Files.list(base.resolve("profiles"))) {
      for (Path f : fs.sorted().toList()) {
        String p = f.getFileName().toString().replace(".json", "");
        mgr.addCertprofile(new CertprofileEntry(new NameId(null, p), "xijson", Files.readString(f)));
        if (!List.of("rootca", "subca", "subca0").contains(p)) {
          eeProfiles.add(p);
        }
      }
    }

    String sweep = null;
    String kem = null;
    for (int i = 1; i < args.length; i++) {
      if (args[i].startsWith("--kem=")) {
        kem = args[i].substring("--kem=".length());
        continue;
      }
      if (args[i].startsWith("--sweep=")) {
        sweep = args[i].substring("--sweep=".length());
        continue;
      }
      String[] nameSpecs = args[i].split(":", 2);
      hierarchy(nameSpecs[0], nameSpecs[1].split(","), out.resolve(nameSpecs[0]));
    }
    if (sweep != null) {
      String[] nameSpecs = sweep.split(":", 2);
      for (String spec : nameSpecs[1].split(",")) {
        try {
          byte[] p12 = newKey(nameSpecs[0] + "-sweep-" + spec, spec);
          X509Cert c = mgr.generateCertificate(nameSpecs[0] + "-iss", "ee",
              csr(p12, nameSpecs[0] + "-sweep-" + spec, "CN=XiPKI sweep " + spec),
              Instant.now().minusSeconds(60), Instant.now().plus(Duration.ofDays(30)));
          pem(out.resolve(nameSpecs[0]).resolve("sweep-" + spec + ".pem"), c.getEncoded(),
              PemEncoder.PemLabel.CERTIFICATE);
          System.out.println("sweep ok   " + spec);
          swept++;
        } catch (Exception ex) {
          System.out.println("sweep FAIL " + spec + ": " + ex);
          failed++;
        }
      }
    }
    if (kem != null) {
      // CA-generated key pairs (the CA's "software" keypair generation; key spec from the profile's
      // keypairGeneration): a KEM key cannot sign a CSR, and XiPKI's own CSR POP for KEM keys is KEM-HMAC.
      String[] nameProfiles = kem.split(":", 2);
      for (String profile : nameProfiles[1].split(",")) {
        try {
          var kc = mgr.generateKeyCert(nameProfiles[0] + "-iss", profile, "CN=kem.example.invalid",
              Instant.now().minusSeconds(60), Instant.now().plus(Duration.ofDays(30)));
          pem(out.resolve(nameProfiles[0]).resolve("sweep-kem-" + profile + ".pem"), kc.cert(),
              PemEncoder.PemLabel.CERTIFICATE);
          System.out.println("kem ok   " + profile);
          kems++;
        } catch (Exception ex) {
          System.out.println("kem FAIL " + profile + ": " + ex);
          failed++;
        }
      }
    }
    mgr.close();
    System.out.printf("done in %.1f s%n", (System.nanoTime() - t0) / 1e9);
    if (failed > 0) {
      System.out.println(failed + " issuance(s) failed");
      System.exit(1);
    }
    System.out.printf("XiPKI 6.7.2 made %d hierarchies, %d CRLs, %d sweep and %d ML-KEM certificates%n",
        hierarchies, 2 * hierarchies, swept, kems);
    System.exit(0);
  }

  static void hierarchy(String name, String[] specs, Path dir) throws Exception {
    long t = System.nanoTime();
    Files.createDirectories(dir);
    Instant nb = Instant.now().minusSeconds(60);
    int[] days = {365, 270, 180, 30};
    String[] ca = {name + "-root", name + "-int", name + "-iss"};
    String[] subject = {"O=XiPKI interop,CN=XiPKI root CA (" + name + ")",
        "O=XiPKI interop,CN=XiPKI intermediate CA (" + name + ")",
        "O=XiPKI interop,CN=XiPKI issuing CA (" + name + ")",
        "CN=XiPKI end entity (" + name + ")"};

    // root: self-signed by the engine's SelfSignedCertBuilder, profile rootca; no subjectAltName entries (the list
    // 6.7.2 added, the gen-rootca command's --san) and the serial number the CA chooses
    byte[] rootP12 = newKey(ca[0], specs[0]);
    X509Cert root = mgr.generateRootCa(caEntry(ca[0], specs[0], rootP12), "rootca", subject[0], null, null,
        nb, nb.plus(Duration.ofDays(days[0])));
    mgr.addCertprofileToCa("subca", ca[0]);

    // intermediate (pathLen 1, profile subca) and issuing CA (pathLen 0, profile subca0), each from a CSR
    X509Cert inter = subCa(ca[1], specs[1], subject[1], ca[0], "subca", nb, days[1], List.of(root));
    mgr.addCertprofileToCa("subca0", ca[1]);
    X509Cert iss = subCa(ca[2], specs[2], subject[2], ca[1], "subca0", nb, days[2], List.of(inter, root));
    for (String p : eeProfiles) {
      mgr.addCertprofileToCa(p, ca[2]);
    }

    byte[] eeP12 = newKey(name + "-ee", specs[3]);
    X509Cert ee = mgr.generateCertificate(ca[2], "ee", csr(eeP12, name + "-ee", subject[3]),
        nb, nb.plus(Duration.ofDays(days[3])));

    byte[] crlEmpty = mgr.generateCrlOnDemand(ca[2]).getEncoded();
    mgr.revokeCertificate(ca[2], ee.serialNumber(), CrlReason.KEY_COMPROMISE, null);
    byte[] crlRevoked = mgr.generateCrlOnDemand(ca[2]).getEncoded();

    X509Cert[] certs = {root, inter, iss, ee};
    String[] files = {"0-root", "1-intermediate", "2-issuing", "3-end-entity"};
    for (int i = 0; i < 4; i++) {
      pem(dir.resolve(files[i] + ".pem"), certs[i].getEncoded(), PemEncoder.PemLabel.CERTIFICATE);
    }
    pem(dir.resolve("crl-empty.pem"), crlEmpty, PemEncoder.PemLabel.X509_CRL);
    pem(dir.resolve("crl-revoked.pem"), crlRevoked, PemEncoder.PemLabel.X509_CRL);
    System.out.printf("%s: %s in %.1f s%n", name, String.join(",", specs), (System.nanoTime() - t) / 1e9);
    hierarchies++;
  }

  static X509Cert subCa(String name, String spec, String subject, String issuer, String profile,
                        Instant nb, int days, List<X509Cert> chain) throws Exception {
    byte[] p12 = newKey(name, spec);
    X509Cert cert = mgr.generateCertificate(issuer, profile, csr(p12, name, subject),
        nb, nb.plus(Duration.ofDays(days)));
    CaEntry entry = caEntry(name, spec, p12);
    entry.setCert(cert);
    entry.setCertchain(chain);
    mgr.addCa(entry);
    return cert;
  }

  static CaEntry caEntry(String name, String spec, byte[] p12) throws Exception {
    BaseCaInfo b = new BaseCaInfo("pkcs12", new Permissions(Set.of("all")));
    String signerConf = new ConfPairs().putPair("algo", spec).putPair("password", PWD)
        .putPair("keystore", "base64:" + Base64.getEncoder().encodeToString(p12)).getEncoded();
    CaEntry e = new CaEntry(b, new NameId(null, name), signerConf);
    b.setSnSize(20);
    b.setNextCrlNo(1);
    b.setNumCrls(30);
    b.setExpirationPeriod(0); // XiPKI refuses to issue within this many days of the CA's own notAfter
    b.setKeepExpiredCertDays(-1);
    b.setSaveCert(true);
    b.setSaveKeypair(false);
    b.setValidityMode(ValidityMode.STRICT);
    b.setStatus(CaStatus.active);
    b.setMaxValidity(Validity.getInstance("10y"));
    b.setCaUris(new CaUris(List.of("http://ca.example.invalid/" + name + ".der"),
        List.of("http://ocsp.example.invalid/" + name), List.of("http://crl.example.invalid/" + name + ".crl"),
        null));
    b.setKeypairGenNames(List.of("software"));
    b.setCrlControl(new CrlControl("interval.hours=24,fullcrl.intervals=7,overlap=3d,interval.time=02:00"));
    return e;
  }

  static byte[] newKey(String name, String spec) throws Exception {
    KeystoreGenerationParameters params = new KeystoreGenerationParameters(PWD.toCharArray());
    params.setRandom(new SecureRandom());
    byte[] p12 = KeyUtil.generateKeyPair3(KeySpec.ofKeySpec(spec), params).keystore();
    Files.write(keys.resolve(name + ".p12"), p12);
    return p12;
  }

  static byte[] csr(byte[] p12, String name, String subject) throws Exception {
    SignerConf conf = new SignerConf().setPassword(PWD).setParallelism(1)
        .setKeystore("file:" + keys.resolve(name + ".p12"));
    ConcurrentSigner signer = securities.securityFactory().createSigner("PKCS12", conf, (X509Cert) null);
    SubjectPublicKeyInfo spki = KeyUtil.createSubjectPublicKeyInfo(signer.publicKey());
    Signer s = signer.borrowSigner();
    try {
      return new PKCS10CertificationRequestBuilder(new X500Name(subject), spki).build(s.x509Signer()).getEncoded();
    } finally {
      signer.requiteSigner(s);
    }
  }

  static void pem(Path f, byte[] der, PemEncoder.PemLabel label) throws Exception {
    Files.write(f, PemEncoder.encode(der, label));
  }
}
