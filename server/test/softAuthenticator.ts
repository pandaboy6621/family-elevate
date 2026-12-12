import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";
import { isoCBOR } from "@simplewebauthn/server/helpers";

/**
 * Minimal platform authenticator for tests: ES256 key, "none" attestation, configurable
 * user verification. Produces the same JSON shapes @simplewebauthn/browser sends.
 */
export class SoftAuthenticator {
  private key: { privateKey: KeyObject; publicKey: KeyObject } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  private credId = randomBytes(16);
  counter = 0;

  /** Saved form, so a CLI tool can keep using the same "phone" across runs. */
  toJSON() {
    return {
      rpID: this.rpID,
      origin: this.origin,
      credId: this.id,
      counter: this.counter,
      privateKey: this.key.privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
    };
  }

  static fromJSON(o: ReturnType<SoftAuthenticator["toJSON"]>): SoftAuthenticator {
    const a = new SoftAuthenticator(o.rpID, o.origin);
    const privateKey = createPrivateKey(o.privateKey);
    a.key = { privateKey, publicKey: createPublicKey(privateKey) };
    a.credId = Buffer.from(o.credId, "base64url");
    a.counter = o.counter;
    return a;
  }

  /** Pretend to be another credential id (to forge with a key nobody pinned). */
  impersonate(credId: string): this {
    this.credId = Buffer.from(credId, "base64url");
    return this;
  }

  constructor(
    public rpID: string,
    public origin: string,
    public opts: { uv?: boolean; countUp?: boolean } = {},
  ) {}

  get id(): string {
    return this.credId.toString("base64url");
  }

  private rpIdHash() {
    return createHash("sha256").update(this.rpID).digest();
  }

  private flags(attested: boolean) {
    // UP | UV? | BE | BS (synced passkey) | AT?
    return 0x01 | (this.opts.uv === false ? 0 : 0x04) | 0x08 | 0x10 | (attested ? 0x40 : 0);
  }

  private coseKey(): Uint8Array {
    const jwk = this.key.publicKey.export({ format: "jwk" });
    return isoCBOR.encode(
      new Map<number, number | Uint8Array>([
        [1, 2], // kty: EC2
        [3, -7], // alg: ES256
        [-1, 1], // crv: P-256
        [-2, new Uint8Array(Buffer.from(jwk.x!, "base64url"))],
        [-3, new Uint8Array(Buffer.from(jwk.y!, "base64url"))],
      ]),
    );
  }

  private clientData(type: string, challenge: string, origin = this.origin) {
    return Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
  }

  register(options: { challenge: string }, override: { origin?: string } = {}): RegistrationResponseJSON {
    const clientData = this.clientData("webauthn.create", options.challenge, override.origin);
    const credLen = Buffer.alloc(2);
    credLen.writeUInt16BE(this.credId.length);
    const authData = Buffer.concat([
      this.rpIdHash(),
      Buffer.from([this.flags(true)]),
      Buffer.alloc(4), // counter 0
      Buffer.alloc(16), // AAGUID
      credLen,
      this.credId,
      Buffer.from(this.coseKey()),
    ]);
    const attestationObject = isoCBOR.encode(
      new Map<string, unknown>([
        ["fmt", "none"],
        ["attStmt", new Map()],
        ["authData", new Uint8Array(authData)],
      ]) as never,
    );
    return {
      id: this.id,
      rawId: this.id,
      type: "public-key",
      response: {
        clientDataJSON: clientData.toString("base64url"),
        attestationObject: Buffer.from(attestationObject).toString("base64url"),
        transports: ["internal", "hybrid"],
      },
      clientExtensionResults: {},
      authenticatorAttachment: "platform",
    };
  }

  assert(options: { challenge: string }, override: { origin?: string } = {}): AuthenticationResponseJSON {
    if (this.opts.countUp) this.counter++;
    const clientData = this.clientData("webauthn.get", options.challenge, override.origin);
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(this.counter);
    const authData = Buffer.concat([this.rpIdHash(), Buffer.from([this.flags(false)]), counter]);
    const signature = sign(
      "sha256",
      Buffer.concat([authData, createHash("sha256").update(clientData).digest()]),
      this.key.privateKey,
    );
    return {
      id: this.id,
      rawId: this.id,
      type: "public-key",
      response: {
        clientDataJSON: clientData.toString("base64url"),
        authenticatorData: authData.toString("base64url"),
        signature: signature.toString("base64url"),
      },
      clientExtensionResults: {},
      authenticatorAttachment: "platform",
    };
  }
}
