/**
 * Two users and a QKD network between them: who can read their data, by how far the QKD key reaches. The three ways are the
 * use cases of ITU-T Y Suppl. 79 (11/2023), clause 8. That supplement leaves post-quantum cryptography out of its scope
 * (clause 6); ITU-T Technical Report XSTR.hyb-qsafe (06/2026), clause 7.1, takes the use cases up for QKD with PQC, and
 * clause 8.3 asks to say which of the two protects from end to end. Here the other cryptography is ML-KEM.
 *
 * Reading only: no authentication, no traffic analysis, no active attacker. ML-KEM stands for every exchange that uses it.
 */
export const REACHES = {
  ends: "1: the QKD key reaches both users",
  middle: "2: the QKD key protects its own portion only",
  forwarded: "3: the QKD key is passed on to both users",
} as const;
export type Reach = keyof typeof REACHES;

/** What has happened: ML-KEM broken after the traffic was recorded, a relay inside the QKD network read, a gateway at its edge read. */
export interface Events { mlkem: boolean; relay: boolean; gateway: boolean }

/** User A to the gateway, through the QKD network, and from the gateway to user B. */
export const PORTIONS = ["from user A to the QKD network", "across the QKD network", "from the QKD network to user B"] as const;

/** Which portions an attacker can read. `inner` is a further ML-KEM key between the two users themselves. */
export function readable(reach: Reach, inner: boolean, e: Events): [boolean, boolean, boolean] {
  const past = !inner || e.mlkem;
  if (reach === "ends") {
    // Both users sit in a node of the QKD network, so there is no gateway on the way.
    const read = e.relay && past;
    return [read, read, read];
  }
  if (reach === "forwarded") {
    const read = (e.relay || e.gateway || e.mlkem) && past;
    return [read, read, read];
  }
  // A gateway decrypts one tunnel and encrypts the next, so what passes it is open there on every portion.
  const access = (e.mlkem || e.gateway) && past;
  return [access, ((e.relay && e.mlkem) || e.gateway) && past, access];
}

/** The keys on each portion, as the figure writes them. */
export function keysOn(reach: Reach, inner: boolean): [string, string, string] {
  const add = inner ? " + ML-KEM of the users" : "";
  if (reach === "middle") return [`ML-KEM${add}`, `QKD + ML-KEM${add}`, `ML-KEM${add}`];
  return [`QKD${add}`, `QKD${add}`, `QKD${add}`];
}
