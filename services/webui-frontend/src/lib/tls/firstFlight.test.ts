/**
 * The sizes /tls gives for its server's answer, ServerHello to Finished, with ML-DSA certificates (checklist row
 * 4.4g.56): recounted here from the messages' fields, by sealing them into records, and, in the CI job tls-demo, by
 * OpenSSL 3.5's s_server, given the same certificates and the end entity's key. s_client's -msg prints the length of each
 * message and the header of each record that OpenSSL sent. The messages must have the page's lengths, and the records its
 * bytes and one change_cipher_spec record more, which the page does not count. OpenSSL 3.5's QUIC client is counted too:
 * three times what it sends first is the limit the page gives for the group. Those parts run only with
 * TLS_FIRST_FLIGHT_SH, a command that runs sh, with OpenSSL 3.5 on its path, on the script it is given on standard input.
 */
import { execSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { setByName, SET_NAMES } from "../pki/build";
import { concat, integer, octetString, oid, seq, tlv, toPem } from "../pki/der";
import { basicConstraints, checkCertificate, maySignCertificates, readCertificate } from "../pki/x509";
import { againstLimit, INITIAL_WINDOW, MEASURED_BYTES, messageBytes, quicLimit, recordBytes, REPORTED_BYTES, serverAnswers } from "./firstFlight";
import { GROUP_NAMES } from "./hybrid";
import { HANDSHAKE } from "./keySchedule";
import { readCertificateMessage } from "./messages";
import { plainRecord, RECORD, sealRecord } from "./testRecords";

const SH = process.env.TLS_FIRST_FLIGHT_SH ?? "";
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const WAYS = ["alone", "withIntermediate"] as const;
const CASES = SET_NAMES.flatMap((set) => WAYS.map((way) => [set, way] as const));
const NAMES: Record<number, string> = { [HANDSHAKE.serverHello]: "ServerHello", [HANDSHAKE.encryptedExtensions]: "EncryptedExtensions",
  [HANDSHAKE.certificate]: "Certificate", [HANDSHAKE.certificateVerify]: "CertificateVerify", [HANDSHAKE.finished]: "Finished" };
const lengths = (messages: Uint8Array[]) => messages.map((m) => [NAMES[m[0]], m.length]);
const certificatesIn = (messages: Uint8Array[]) => readCertificateMessage(messages.find((m) => m[0] === HANDSHAKE.certificate)!);
/** The figures the page shows over X25519MLKEM768: every length in them is fixed. */
const SHOWN = { "ML-DSA-44": [7_870, 11_960], "ML-DSA-65": [10_288, 15_907], "ML-DSA-87": [13_564, 21_141] };
const SHOWN_QUIC = { "ML-DSA-44": [7_777, 11_867], "ML-DSA-65": [10_195, 15_814], "ML-DSA-87": [13_471, 21_048] };
/** What a QUIC server may send first, for each of the page's groups. */
const QUIC_LIMITS = { x25519: 3600, X25519MLKEM768: 7200, SecP256r1MLKEM768: 7200, SecP384r1MLKEM1024: 7200, MLKEM1024X448: 7200 };

describe("the size of the server's answer", () => {
  it.each(CASES)("%s, %s: is what its messages' fields and their records add up to", (set, way) => {
    const messages = serverAnswers(set, "X25519MLKEM768", random)[way];
    const certs = certificatesIn(messages);
    expect(certs).toHaveLength(way === "alone" ? 1 : 2);
    const share = 1088 + 32;
    expect(lengths(messages)).toEqual([
      // Version, random, session ID, suite, compression; then the extensions' length, supported_versions and key_share.
      ["ServerHello", 4 + 2 + 32 + 33 + 2 + 1 + 2 + 6 + 8 + share],
      ["EncryptedExtensions", 4 + 2],
      ["Certificate", 4 + 1 + 3 + certs.reduce((n, der) => n + 3 + der.length + 2, 0)],
      ["CertificateVerify", 4 + 2 + 2 + setByName(set).sigBytes],
      ["Finished", 4 + 32],
    ]);
    expect(messages.every((m) => m.length <= 2 ** 14)).toBe(true);
    const keys = { key: random(16), iv: random(12) };
    const [serverHello, ...sealed] = messages;
    const records = concat(plainRecord(RECORD.handshake, serverHello), ...sealed.map((m, i) => sealRecord(keys, i, RECORD.handshake, m)));
    expect(recordBytes(messages)).toBe(records.length);
    expect(records.length).toBe(SHOWN[set][WAYS.indexOf(way)]);
    // Without the records: five headers of 5 bytes, and a content type and a tag on the four that are sealed.
    expect(messageBytes(messages)).toBe(records.length - 5 * 5 - 4 * 17);
    expect(messageBytes(messages)).toBe(SHOWN_QUIC[set][WAYS.indexOf(way)]);
  });

  it.each(SET_NAMES)("%s: the second certificate is the CA's that signed the first, and all of it is of the set", (set) => {
    const [leaf, ca] = certificatesIn(serverAnswers(set, "x25519", random).withIntermediate).map(readCertificate);
    expect(checkCertificate(leaf, ca.publicKey, new Date()).filter((c) => !c.ok)).toEqual([]);
    expect([leaf.issuer.raw, basicConstraints(ca)?.cA, maySignCertificates(ca, "").ok]).toEqual([ca.subject.raw, true, true]);
    expect(ca.issuer.raw).not.toEqual(ca.subject.raw);
    expect([leaf.spkiOid, ca.spkiOid]).toEqual([setByName(set).oid, setByName(set).oid]);
    expect(ca.signature).toHaveLength(setByName(set).sigBytes);
  });
});

describe("the initial window", () => {
  it("is RFC 6928's upper bound for segments of 1460 bytes, itself still within", () => {
    expect(INITIAL_WINDOW).toBe(Math.min(10 * 1460, Math.max(2 * 1460, 14600)));
    expect(againstLimit(14_600, INITIAL_WINDOW)).toBe("within 14,600 bytes");
    expect(againstLimit(14_601, INITIAL_WINDOW)).toBe("over 14,600 bytes by 1");
    expect(againstLimit(15_906, INITIAL_WINDOW)).toBe("over 14,600 bytes by 1,306");
  });
});

describe("QUIC's limit before the client's address is validated", () => {
  it("is three times the datagrams of 1200 bytes that hold the ClientHello", () => {
    expect([1, 1200, 1201, 2400, 2401].map(quicLimit)).toEqual([3600, 3600, 7200, 7200, 10_800]);
  });

  it("is what the page gives for each of its groups, none of them near a multiple of 1200", () => {
    const hellos = GROUP_NAMES.map((g) => [g, serverAnswers("ML-DSA-44", g, random).clientHello] as const);
    expect(Object.fromEntries(hellos.map(([g, n]) => [g, quicLimit(n)]))).toEqual(QUIC_LIMITS);
    for (const [, n] of hellos) expect(quicLimit(n + 100)).toBe(quicLimit(n));
  });
});

describe("the external report's totals", () => {
  it("are two public keys and three signatures of the set, and the same 2505 bytes more for each", () => {
    expect(SET_NAMES.map((s) => REPORTED_BYTES[s] - 2 * setByName(s).pkBytes - 3 * setByName(s).sigBytes)).toEqual([2505, 2505, 2505]);
  });
});

describe("another group's OpenSSL server", () => {
  it("sent the bytes this page gives and the same 67 more, whichever set its certificates were of", () => {
    expect(SET_NAMES.map((s) => MEASURED_BYTES[s] - SHOWN[s][1])).toEqual([67, 67, 67]);
  });
});

describe.skipIf(!SH)("OpenSSL 3.5's s_server, given the page's certificates", () => {
  it.each(CASES)("%s, %s: sends messages of the page's lengths, and its bytes with one change_cipher_spec record more", (set, way) => {
    const draws: ReturnType<typeof random>[] = [];
    const messages = serverAnswers(set, "X25519MLKEM768", (n) => { draws.push(random(n)); return draws.at(-1)!; })[way];
    const [leaf, ca] = certificatesIn(messages).map((der) => toPem("CERTIFICATE", der));
    // makeMlDsaChain's second draw is the end entity's seed; OpenSSL refuses a key that is not the certificate's.
    const key = toPem("PRIVATE\x20KEY", seq(integer(0), seq(oid(setByName(set).oid)), octetString(tlv(0x80, draws[1]))));
    const file = (name: string, pem: string) => `cat > /tmp/${name}.pem <<'PEM'\n${pem}\nPEM\n`;
    const out = execSync(SH, { encoding: "utf8", input: `${file("leaf", leaf)}${file("key", key)}${ca ? file("ca", ca) : ""}
      openssl s_server -tls1_3 -groups X25519MLKEM768 -accept 127.0.0.1:4433 -cert /tmp/leaf.pem -key /tmp/key.pem \
        ${ca ? "-cert_chain /tmp/ca.pem" : ""} -quiet > /tmp/server.txt 2>&1 &
      for i in $(seq 1 50); do
        echo Q | openssl s_client -connect 127.0.0.1:4433 -tls1_3 -groups X25519MLKEM768 -ciphersuites TLS_AES_128_GCM_SHA256 -msg \
          > /tmp/client.txt 2>&1 && break
        sleep 0.2
      done
      cat /tmp/client.txt /tmp/server.txt` });
    const answer = out.slice(out.indexOf("<<<"), out.search(/>>> TLS 1\.3, Handshake \[length \w+\], Finished/));
    expect([...answer.matchAll(/^<<< TLS 1\.3, Handshake \[length (\w+)\], (\w+)/gm)].map((m) => [m[2], parseInt(m[1], 16)]), out)
      .toEqual(lengths(messages));
    const records = [...answer.matchAll(/^<<< .*RecordHeader \[length 0005\]\n +(\w\w) 03 03 (\w\w) (\w\w)$/gm)]
      .map((m) => ({ type: parseInt(m[1], 16), bytes: 5 + parseInt(m[2] + m[3], 16) }));
    expect(records.filter((r) => r.type === RECORD.changeCipherSpec)).toEqual([{ type: RECORD.changeCipherSpec, bytes: 6 }]);
    expect(records.reduce((n, r) => n + r.bytes, 0)).toBe(recordBytes(messages) + 6);
  }, 30_000);
});

describe.skipIf(!SH)("OpenSSL 3.5's QUIC client", () => {
  // Not MLKEM1024X448, which OpenSSL 3.5 does not have as a TLS group.
  it("sends first, for each group, a third of what the page says the server may answer with", () => {
    const groups = GROUP_NAMES.filter((g) => g !== "MLKEM1024X448");
    // A socket that never answers: the datagrams that come before a pause of 0.3 seconds are the client's first.
    const out = execSync(SH, { encoding: "utf8", input: `cat > /tmp/first.pl <<'PERL'
use IO::Socket::INET; use IO::Select;
for my $g (@ARGV) {
  my $s = IO::Socket::INET->new(Proto => "udp", LocalAddr => "127.0.0.1") or die $!;
  my $pid = fork; die $! unless defined $pid;
  if (!$pid) { open STDIN, "<", "/dev/null"; open STDOUT, ">", "/dev/null"; open STDERR, ">", "/dev/null";
    exec "openssl", "s_client", "-quic", "-alpn", "h3", "-groups", $g, "-connect", "127.0.0.1:" . $s->sockport; exit 1; }
  my ($sel, $wait, @got) = (IO::Select->new($s), 10);
  while ($sel->can_read($wait)) { $s->recv(my $d, 65535); push @got, length $d; $wait = 0.3; }
  kill "KILL", $pid; waitpid $pid, 0;
  print "$g @got\\n";
}
PERL
      perl /tmp/first.pl ${groups.join(" ")}` });
    const first = Object.fromEntries(out.trim().split("\n").map((l) => l.split(" ")).map(([g, ...n]) => [g, n.map(Number)]));
    for (const g of groups) expect([g, first[g].every((n) => n === 1200), 3 * first[g].reduce((a, n) => a + n, 0)], out).toEqual([g, true, QUIC_LIMITS[g]]);
  }, 60_000);
});
