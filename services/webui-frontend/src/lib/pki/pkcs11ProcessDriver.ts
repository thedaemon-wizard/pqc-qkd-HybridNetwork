/**
 * A PKCS#11 3.2 module as a TokenDriver, for the CI-only tests that hold /ca's model of a token to a real one
 * (pkcs11Kryoptic.test.ts, Kryoptic, checklist rows 4.4h.42 and 4.4h.45; pkcs11SoftHsm.test.ts, the second software
 * token, row 4.4h.50): one process of tools/enterprise-pki/pkcs11_token.py, which calls the module's C functions,
 * with a fresh token in a temporary directory, or in `dir`, kept once the process has finished, for OpenSSL through
 * pkcs11-provider to use the same token (pkcs11Provider.test.ts, rows 4.4h.62 to 4.4h.64). wolfPKCS11 2.2.0, the third
 * token (pkcs11WolfPkcs11.test.ts, row 4.4h.94), takes no CKA_ALLOWED_MECHANISMS, so `allowedMechanisms: false` asks
 * for keys without it. Test support only: it needs Node, and no page imports it.
 */
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createInterface } from "node:readline";
import { hex } from "./der";
import type { AttributeName, AttributeValue, MechanismName, ObjectClass } from "./pkcs11Model";
import type { TokenDriver } from "./pkcs11Script";
import type { SetName } from "./build";
import type { MlKemSetName } from "./mlkemKeys";

const TOOL = "../../tools/enterprise-pki/pkcs11_token.py";

const fromHex = (s: string) => Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));

/**
 * One process of the Python tool for `module`, whose function list is read from `header` (PKCS#11 3.2); the token in
 * `opts.dir` (new or empty) when given, which outlives the process. With `opts.allowedMechanisms` false, the private
 * keys it generates carry no CKA_ALLOWED_MECHANISMS (by default they name CKM_ML_DSA or CKM_ML_KEM alone).
 */
export class Pkcs11ProcessDriver implements TokenDriver {
  private readonly proc: ChildProcessWithoutNullStreams;
  private readonly waiting: ((line: string) => void)[] = [];
  private readonly exited: Promise<number | null>;
  /** Why the tool is gone, once it is: every request then gets that as its answer rather than waiting for a line. */
  private gone?: string;
  private stderr = "";

  private readonly allowed: boolean;

  constructor(module: string, header: string, opts: { dir?: string; allowedMechanisms?: boolean } = {}) {
    this.allowed = opts.allowedMechanisms ?? true;
    this.proc = spawn("python3", ["-I", TOOL, "--module", module, "--header", header, ...(opts.dir ? ["--dir", opts.dir] : [])],
      { stdio: ["pipe", "pipe", "pipe"] });
    this.proc.stderr.on("data", (d: Buffer) => { this.stderr += d.toString(); });
    // A request written after the tool has gone is answered below; the pipe's own error is not the news.
    this.proc.stdin.on("error", () => undefined);
    // "close", not "exit": by then every line the tool wrote has been read.
    this.exited = new Promise((resolve) => this.proc.on("close", (code) => {
      this.gone = JSON.stringify({ rv: "error", error: `pkcs11_token.py exited (${code}): ${this.stderr.trim().slice(-300)}` });
      for (const answer of this.waiting.splice(0)) answer(this.gone);
      resolve(code);
    }));
    createInterface({ input: this.proc.stdout }).on("line", (line) => this.waiting.shift()?.(line));
  }

  private ask(req: Record<string, unknown>): Promise<Record<string, unknown>> {
    return new Promise((resolve) => {
      if (this.gone) {
        resolve(JSON.parse(this.gone) as Record<string, unknown>);
        return;
      }
      this.waiting.push((line) => resolve(JSON.parse(line) as Record<string, unknown>));
      this.proc.stdin.write(`${JSON.stringify(req)}\n`);
    });
  }

  close() {
    this.proc.stdin.end();
  }

  /** C_CloseSession and C_Finalize, then the process's end: the token is the next consumer's. Its C_Finalize's answer. */
  async finish(): Promise<string> {
    const rv = (await this.ask({ op: "finalize" })).rv as string;
    this.proc.stdin.end();
    await this.exited;
    return rv;
  }

  async init(soPin: string, pin: string, label: string) {
    return (await this.ask({ op: "init", so_pin: soPin, pin, label })).rv as string;
  }
  async generate(set: SetName | MlKemSetName, id: string, use: boolean) {
    const a = await this.ask({ op: "generate", id, set, ...(set.startsWith("ML-KEM") ? { decapsulate: use } : { sign: use }),
      ...(this.allowed ? {} : { allowed: false }) });
    if (a.rv !== "CKR_OK") return { rv: a.rv as string };
    return { rv: a.rv as string, publicHandle: a.public_handle as number, privateHandle: a.private_handle as number,
      publicKey: fromHex(a.public as string), kept: a.attributes as Partial<Record<AttributeName, boolean>> };
  }
  async find(cls: ObjectClass, id: string) {
    const a = await this.ask({ op: "find", id, class: cls === "CKO_PRIVATE_KEY" ? "private" : "public" });
    return { rv: a.rv as string, handles: (a.handles as number[] | undefined) ?? [] };
  }
  async sign(handle: number, mechanism: MechanismName, data: Uint8Array) {
    const a = await this.ask({ op: "sign", handle, mechanism, data: hex(data) });
    return { rv: a.rv as string, ...(typeof a.signature === "string" ? { signature: fromHex(a.signature) } : {}) };
  }
  async get(handle: number, attr: AttributeName) {
    const a = await this.ask({ op: "get", handle, attribute: attr });
    const v = a.value;
    return { rv: a.rv as string, ...(typeof v === "string" ? { value: fromHex(v) } : typeof v === "boolean" ? { value: v } : {}) };
  }
  async encapsulate(handle: number) {
    const a = await this.ask({ op: "encapsulate", handle });
    return { rv: a.rv as string, ...(typeof a.ciphertext === "string" ? { ciphertext: fromHex(a.ciphertext), handle: a.handle as number } : {}) };
  }
  async decapsulate(handle: number, ciphertext: Uint8Array) {
    const a = await this.ask({ op: "decapsulate", handle, ciphertext: hex(ciphertext) });
    return { rv: a.rv as string, ...(typeof a.handle === "number" ? { handle: a.handle } : {}) };
  }
  async set(handle: number, attr: AttributeName, value: AttributeValue) {
    return (await this.ask({ op: "set", handle, attribute: attr, value })).rv as string;
  }
  async login(pin: string) {
    return (await this.ask({ op: "login", pin })).rv as string;
  }
  async logout() {
    return (await this.ask({ op: "logout" })).rv as string;
  }
}
