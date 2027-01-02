// One TLS connection with the defaults of Node.js, Bun or Deno: with a host and a port as the client, without as the server on 4433 (../measure.py).
// With LAB_CA, the file of an authority, the client checks the certificate and the name lab.example (../certificates.py).
import { readFileSync } from "node:fs";
import https from "node:https";
import process from "node:process";

const [host, port] = process.argv.slice(2);
if (host) {
  // Without one the lab's certificate is its own issuer, and nothing here depends on whom it names.
  const check = process.env.LAB_CA ? { ca: readFileSync(process.env.LAB_CA), servername: "lab.example" } : { rejectUnauthorized: false };
  https.get({ host, port, path: "/", ...check }, (r) => r.resume().on("end", () => process.exit(0)));
} else {
  https.createServer({ cert: readFileSync("/lab/tls.crt"), key: readFileSync("/lab/tls.key") }, (_, r) => r.end("ok")).listen(4433, "0.0.0.0");
}
