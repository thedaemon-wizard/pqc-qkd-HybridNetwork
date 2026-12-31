// One TLS connection with the defaults of Node.js, Bun or Deno: with a host and a port as the client, without as the server on 4433 (../measure.py).
import { readFileSync } from "node:fs";
import https from "node:https";
import process from "node:process";

const [host, port] = process.argv.slice(2);
if (host) {
  // The lab's certificate is its own issuer, and nothing here depends on whom it names.
  https.get({ host, port, path: "/", rejectUnauthorized: false }, (r) => r.resume().on("end", () => process.exit(0)));
} else {
  https.createServer({ cert: readFileSync("/lab/tls.crt"), key: readFileSync("/lab/tls.key") }, (_, r) => r.end("ok")).listen(4433, "0.0.0.0");
}
