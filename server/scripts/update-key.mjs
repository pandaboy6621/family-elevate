// Makes the key that signs agent updates. Run once, from the repository folder:
//
//   node server/scripts/update-key.mjs | gh secret set UPDATE_SIGNING_KEY
//
// The private key goes only to standard output (so straight into the GitHub secret, never to
// disk). The public half is written to windows/update-key.json: commit it. PCs pin it at install.
// --force replaces an existing key: PCs that have the old one must then be reinstalled.
import { generateKeyPairSync } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const path = fileURLToPath(new URL("../../windows/update-key.json", import.meta.url));
if (process.stdout.isTTY) {
  console.error("This prints a private key. Pipe it: node server/scripts/update-key.mjs | gh secret set UPDATE_SIGNING_KEY");
  process.exit(1);
}
if (JSON.parse(readFileSync(path, "utf8")).x && !process.argv.includes("--force")) {
  console.error("windows/update-key.json already has a key. PCs trust it; use --force only to replace it.");
  process.exit(1);
}
const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const { x, y } = publicKey.export({ format: "jwk" });
writeFileSync(path, JSON.stringify({ x, y }) + "\n");
process.stdout.write(privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"));
console.error("Public key written to windows/update-key.json. Commit it.");
