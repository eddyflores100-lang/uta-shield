// Audit telemetry. Signed mode uses a dedicated Ed25519 operator key.
import { appendFileSync, closeSync, constants, fstatSync, fsyncSync, openSync, writeFileSync } from "node:fs";
import { createHash, createPrivateKey, createPublicKey, randomUUID, sign, verify } from "node:crypto";

const SCHEMA = "uta-shield.audit.v1";
const DOMAIN = Buffer.from(SCHEMA + "\n");
function canonical(value) {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value !== null && typeof value === "object") {
    return "{" + Object.keys(value).sort().map(k => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
  }
  return JSON.stringify(value);
}
const bytes = value => Buffer.concat([DOMAIN, Buffer.from(canonical(value))]);
const keyId = key => createHash("sha256").update(key.export({ type: "spki", format: "der" })).digest("hex");
const normalize = value => JSON.parse(JSON.stringify(value));

export function verifyAuditRecord(record, trustedPublicKey) {
  try {
    const key = trustedPublicKey?.type === "public" ? trustedPublicKey : createPublicKey(trustedPublicKey);
    if (key.asymmetricKeyType !== "ed25519") return false;
    const { signature, ...unsigned } = normalize(record);
    if (unsigned.schema !== SCHEMA || unsigned.algorithm !== "Ed25519" || unsigned.key_id !== keyId(key) ||
        typeof signature !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(signature)) return false;
    const raw = Buffer.from(signature, "base64url");
    return raw.toString("base64url") === signature && verify(null, bytes(unsigned), key, raw);
  } catch { return false; }
}

export class AuditUnavailableError extends Error {
  constructor(cause) {
    super("signed audit unavailable", { cause });
    this.code = "UTA_AUDIT_UNAVAILABLE";
  }
}

function appendSigned(file, contents) {
  const fd = openSync(file, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT |
    (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0), 0o600);
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || info.nlink !== 1 || (info.mode & 0o077)) throw new Error("audit file must be a private regular file");
    if (contents) { writeFileSync(fd, contents); fsyncSync(fd); }
  } finally { closeSync(fd); }
}

export class AuditLog {
  #privateKey;
  #keyId;
  constructor({ file = null, memory = 500, signingKey = null } = {}) {
    this.file = file;
    this.ring = [];
    this.max = memory;
    this.seq = 0;
    this.streamId = randomUUID();
    this.#privateKey = signingKey == null ? null : (signingKey.type === "private" ? signingKey : createPrivateKey(signingKey));
    if (this.#privateKey && this.#privateKey.asymmetricKeyType !== "ed25519") {
      throw new TypeError("audit signing requires an Ed25519 private key");
    }
    this.#keyId = this.#privateKey ? keyId(createPublicKey(this.#privateKey)) : null;
    // Detect an unwritable destination before listening. Do not change an existing file's mode.
    if (this.#privateKey && this.file) appendSigned(this.file, "");
  }

  log(event) {
    const base = { ...event, ts: new Date().toISOString(), seq: this.seq + 1 };
    let record = base;
    if (this.#privateKey) {
      try {
        const unsigned = normalize({ ...base, schema: SCHEMA, algorithm: "Ed25519", key_id: this.#keyId, stream_id: this.streamId });
        delete unsigned.signature;
        record = { ...unsigned, signature: sign(null, bytes(unsigned), this.#privateKey).toString("base64url") };
        if (this.file) appendSigned(this.file, JSON.stringify(record) + "\n");
      } catch (error) { throw new AuditUnavailableError(error); }
    } else if (this.file) {
      try { appendFileSync(this.file, JSON.stringify(record) + "\n", { mode: 0o600 }); } catch { /* legacy best effort */ }
    }
    this.seq++;
    this.ring.push(this.#privateKey ? normalize(record) : record);
    if (this.ring.length > this.max) this.ring.shift();
    return record;
  }

  last(n = 20) {
    const rows = this.ring.slice(-n);
    return this.#privateKey ? normalize(rows) : rows;
  }

  stats() {
    const byVerdict = Object.create(null);
    for (const r of this.ring) byVerdict[r.verdict] = (byVerdict[r.verdict] || 0) + 1;
    return { events: this.ring.length, by_verdict: byVerdict, ...(this.#keyId ? { algorithm: "Ed25519", key_id: this.#keyId } : {}) };
  }
}
