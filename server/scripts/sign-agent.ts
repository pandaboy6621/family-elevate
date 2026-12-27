// Release step: writes and signs the list of agent files that PCs update to.
//   UPDATE_SIGNING_KEY=<base64 PKCS#8> npx tsx scripts/sign-agent.ts 1.2.0
// Output goes next to the built tile DLL (windows/credprov/bin), which the image already ships.
import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { loadAgent, MANIFEST_FILE, SIGNATURE_FILE } from "../src/agent.js";

const version = process.argv[2] ?? "";
if (!/^\d{1,5}\.\d{1,5}\.\d{1,5}$/.test(version)) throw new Error(`Not a release version: "${version}"`);
const root = process.env.AGENT_DIR ?? fileURLToPath(new URL("../../windows/", import.meta.url));
const key = createPrivateKey({ key: Buffer.from(process.env.UPDATE_SIGNING_KEY ?? "", "base64"), format: "der", type: "pkcs8" });

const pinned = JSON.parse(readFileSync(`${root}/update-key.json`, "utf8")) as { x: string; y: string };
const jwk = createPublicKey(key).export({ format: "jwk" });
if (jwk.crv !== "P-256" || jwk.x !== pinned.x || jwk.y !== pinned.y) {
  throw new Error("UPDATE_SIGNING_KEY doesn't belong to windows/update-key.json: PCs would refuse this update");
}

const files = loadAgent(root).files.filter((f) => f.name !== MANIFEST_FILE && f.name !== SIGNATURE_FILE);
if (!files.some((f) => f.name === "FamilyElevateCP.dll")) throw new Error("FamilyElevateCP.dll missing: build the tile first");
const manifest = Buffer.from(JSON.stringify({ version, files: files.map(({ name, sha256 }) => ({ name, sha256 })) }));
writeFileSync(`${root}/credprov/bin/${MANIFEST_FILE}`, manifest);
writeFileSync(`${root}/credprov/bin/${SIGNATURE_FILE}`, sign("sha256", manifest, key).toString("base64url"));
console.log(`Signed agent ${version}: ${files.length} files`);
