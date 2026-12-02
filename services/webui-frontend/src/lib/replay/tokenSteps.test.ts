/**
 * The figure of /ca's issuing CA working through the model PKCS#11 token (checklist row 4.4h.43): one arrow per run
 * of calls, the three signatures named for what they sign, the side panel lit only where the key and the signatures
 * are, and each of the page's requests the token must refuse ending the run with the standard's return value.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { Pkcs11Token } from "../pki/pkcs11Model";
import { breakToken, ModelDriver, tokenCa, TOKEN_BREAKS } from "../pki/pkcs11Script";
import { tokenSteps } from "./tokenSteps";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`token steps/${label}/${n++}`), { dkLen: len }) as Uint8Array<ArrayBuffer>;
}
const AT = new Date(Date.UTC(2026, 11, 3, 12));

async function made(label: string) {
  const token = new Pkcs11Token(seeded(label));
  const d = new ModelDriver(token);
  const ca = await tokenCa(d, AT, seeded(`${label}/hierarchy`));
  return { token, d, ca };
}

describe("the calls to the token, drawn", () => {
  it("makes the token ready, the key pair, then signs the CA's request, the end entity's certificate and the CRL", async () => {
    const { token } = await made("good");
    const steps = tokenSteps(token.calls);
    expect(steps.map((s) => s.label)).toEqual(["C_Initialize", "C_InitToken", "C_OpenSession", "C_Login", "C_InitPIN", "C_Logout",
      "C_Login", "C_GenerateKeyPair", "C_GetAttributeValue ×9", "C_SignInit", "C_Sign", "C_SignInit", "C_Sign", "C_SignInit", "C_Sign"]);
    expect(steps.every((s) => s.message?.detail === "CKR_OK" && !s.failure)).toBe(true);
    const signed = steps.filter((s) => s.label === "C_Sign").map((s) => s.text);
    expect(signed[0]).toContain("its own certificate request");
    expect(signed[1]).toContain("the end entity's certificate");
    expect(signed[2]).toContain("the CRL");
    // The private key is lit at the token alone; the signatures reach the CA.
    const lit = new Set(steps.flatMap((s) => s.lights));
    expect([...lit].sort()).toEqual(["login:ca", "login:token", "private:token", "public:ca", "public:token", "signatures:ca"]);
  });

  it.each(TOKEN_BREAKS.map((b) => [b.id, b] as const))("asked to %s, the run ends with the token's refusal", async (_id, b) => {
    const { token, d, ca } = await made(`break ${b.id}`);
    expect(await breakToken(d, ca.handle, b.id)).toBe(b.expect);
    const steps = tokenSteps(token.calls, b.why);
    const last = steps[steps.length - 1];
    expect(last.failure).toMatchObject({ by: "token", alert: b.expect, why: b.why });
    expect(steps.filter((s) => s.failure)).toHaveLength(1);
  });
});
