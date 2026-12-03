/**
 * A PKCS#11 3.2 module as a TokenDriver, for the CI-only tests that hold /ca's model of a token to a real one
 * (pkcs11Kryoptic.test.ts, Kryoptic, checklist rows 4.4h.42 and 4.4h.45; pkcs11SoftHsm.test.ts, the second software
 * token, row 4.4h.50): one process of tools/enterprise-pki/pkcs11_token.py, which calls the module's C functions,
 * with a fresh token in a temporary directory. Test support only: it needs Node, and no page imports it.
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

/** One process of the Python tool for `module`, whose function list is read from `header` (PKCS#11 3.2). */
export class Pkcs11ProcessDriver implements TokenDriver {
  private readonly proc: ChildProcessWithoutNullStreams;
  private readonly waiting: ((line: string) => void)[] = [];

  constructor(module: string, header: string) {
    this.proc = spawn("python3", ["-I", TOOL, "--module", module, "--header", header], { stdio: ["pipe", "pipe", "pipe"] });
    createInterface({ input: this.proc.stdout }).on("line", (line) => this.waiting.shift()?.(line));
  }

  private ask(req: Record<string, unknown>): Promise<Record<string, unknown>> {
    return new Promise((resolve) => {
      this.waiting.push((line) => resolve(JSON.parse(line) as Record<string, unknown>));
      this.proc.stdin.write(`${JSON.stringify(req)}\n`);
    });
  }

  close() {
    this.proc.stdin.end();
  }

  async init(soPin: string, pin: string, label: string) {
    return (await this.ask({ op: "init", so_pin: soPin, pin, label })).rv as string;
  }
  async generate(set: SetName | MlKemSetName, id: string, use: boolean) {
    const a = await this.ask({ op: "generate", id, set, ...(set.startsWith("ML-KEM") ? { decapsulate: use } : { sign: use }) });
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
