import type { Pkcs11Call } from "../pki/pkcs11Model";
import type { ReplayStep } from "./replay";

/**
 * The steps of `/ca`'s issuing CA working through a PKCS#11 3.2 token, from the model token's own record of its calls
 * (`Pkcs11Token.calls`): the CA's software on one lane and the token on the other, each call an arrow labelled with its
 * function and the return value that came back. Calls of one function in a row are one arrow. The three signatures
 * are named for what they sign, in the order the hierarchy is made: the issuing CA's own request, the end entity's
 * certificate, the CRL. A call the token refuses ends the run there, with the standard's reason.
 *
 * The side panel lights the user's login at both, the key pair and the private key at the token alone (it never
 * leaves), and each signature at the CA once C_Sign returned it.
 */
export const TOKEN_LANES = [
  { id: "ca", label: "CA software" },
  { id: "token", label: "Token" },
] as const;

export const TOKEN_ROWS = [
  { id: "login", label: "User logged in" },
  { id: "private", label: "Private key" },
  { id: "public", label: "Public key" },
  { id: "signatures", label: "Signatures" },
] as const;

/** The dashed box: what holds the same model elsewhere. */
export const TOKEN_CI = {
  title: "Checked in CI, not on this run",
  lines: ["The same 19 requests asked of", "Kryoptic 1.5.5, a PKCS#11 3.2", "software token: 17 alike, two", "differences pinned (4.4h.42)"],
} as const;

const SIGNED = ["its own certificate request", "the end entity's certificate", "the CRL"];

const SAYS: Record<string, string> = {
  C_Initialize: "The CA's software loads the token's library and initialises it.",
  C_InitToken: "The token is initialised with the security officer's PIN and a label.",
  C_OpenSession: "A read-write session with the token.",
  C_InitPIN: "The security officer sets the user's PIN.",
  C_Logout: "The session logs out; the handles of private objects become invalid (PKCS#11 3.2 section 5.6.10).",
  C_GenerateKeyPair: "The token makes an ML-DSA-65 key pair inside it with CKM_ML_DSA_KEY_PAIR_GEN: the private key sensitive, "
    + "not extractable, CKM_ML_DSA the one mechanism it allows. The CA's software gets two handles, not the key.",
  C_GetAttributeValue: "The CA's software reads the public key (CKA_VALUE) and how the private key is kept; the private key's value it cannot read.",
  C_SetAttributeValue: "The CA's software asks the token to change one of the private key's attributes.",
  C_FindObjects: "The CA's software looks the private key up by its CKA_ID.",
  C_SignInit: "The CA's software starts a signature with CKM_ML_DSA and the private key's handle.",
};

/** One arrow per run of calls to the same function with the same return value. */
function grouped(calls: readonly Pkcs11Call[]): { fn: string; rv: string; args: string; n: number }[] {
  const out: { fn: string; rv: string; args: string; n: number }[] = [];
  for (const c of calls) {
    const last = out[out.length - 1];
    if (last && last.fn === c.fn && last.rv === c.rv && c.fn !== "C_Sign" && c.fn !== "C_SignInit") last.n++;
    else out.push({ fn: c.fn, rv: c.rv, args: c.args, n: 1 });
  }
  return out;
}

export function tokenSteps(calls: readonly Pkcs11Call[], why?: string): ReplayStep[] {
  const steps: ReplayStep[] = [];
  let signatures = 0;
  for (const g of grouped(calls)) {
    const name = g.n > 1 ? `${g.fn} ×${g.n}` : g.fn;
    const ok = g.rv === "CKR_OK";
    const lights: string[] = [];
    if (g.fn === "C_Login" && ok && g.args === "CKU_USER") lights.push("login:ca", "login:token");
    if (g.fn === "C_GenerateKeyPair" && ok) lights.push("private:token", "public:token");
    if (g.fn === "C_GetAttributeValue" && ok) lights.push("public:ca");
    const signing = g.fn === "C_Sign" && ok;
    if (signing) {
      lights.push("signatures:ca");
      signatures++;
    }
    const said = g.fn === "C_Login" ? (g.args === "CKU_SO" ? "The security officer logs in." : "The user logs in with the user's PIN.")
      : signing ? `The token signs ${SIGNED[signatures - 1] ?? "the data"} with ML-DSA-65 (CKM_ML_DSA, empty context) and returns the signature.`
        : SAYS[g.fn] ?? g.fn;
    steps.push({ label: name, lights, message: { from: "ca", to: "token", name, detail: g.rv },
      text: `${said} The token answers ${g.rv}.` });
    if (!ok) {
      steps.push({ label: `✕ ${g.rv}`, actor: "token", lights: [], check: { name: g.rv, ok: false },
        text: `The token refuses it: ${g.rv}${why ? `, since ${why}` : ""}.`,
        failure: { message: name, from: "ca", by: "token", alert: g.rv, why: why ?? g.rv } });
      return steps;
    }
  }
  return steps;
}
