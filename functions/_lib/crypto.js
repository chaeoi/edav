// Envelope encryption primitives built exclusively on WebCrypto.
//
// Hierarchy:
//   password + salt ──PBKDF2──> KEK ──AES-256-GCM(AAD: username)──> vault_key (32B)
//   vault_key ──┬── HMAC-SHA256 ──> path_hash, blob_id, version_hash
//               ├── HKDF("edav/path-key/v1") ──> AES-256-GCM(AAD: path_hash) for paths
//               └── HKDF("edav/blob-key/v1:" + blob_id) ──> AES-256-GCM(AAD: blob_id + kind) for blobs

const enc = new TextEncoder();
const dec = new TextDecoder();

export function toBytes(value) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  return new Uint8Array(value);
}

export function b64uEncode(input) {
  const bytes = toBytes(input);
  let binary = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64uDecode(str) {
  let padded = str.replace(/-/g, "+").replace(/_/g, "/");
  while (padded.length % 4) padded += "=";
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export function toHex(input) {
  const bytes = toBytes(input);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export async function sha256Hex(data) {
  const payload = typeof data === "string" ? enc.encode(data) : toBytes(data);
  const digest = await crypto.subtle.digest("SHA-256", payload);
  return toHex(digest);
}

export function timingSafeEqualStrings(a, b) {
  const ba = enc.encode(String(a));
  const bb = enc.encode(String(b));
  if (ba.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ba.length; i++) diff |= ba[i] ^ bb[i];
  return diff === 0;
}

async function importHkdfBase(rawBytes) {
  return crypto.subtle.importKey("raw", rawBytes, "HKDF", false, ["deriveKey"]);
}

async function deriveAesKey(hkdfBase, salt, info) {
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: enc.encode(info) },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function aesGcmEncrypt(key, plaintext, aad) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const params = aad
    ? { name: "AES-GCM", iv: nonce, additionalData: enc.encode(aad) }
    : { name: "AES-GCM", iv: nonce };
  const ct = await crypto.subtle.encrypt(params, key, toBytes(plaintext));
  return { nonce, ct: new Uint8Array(ct) };
}

async function aesGcmDecrypt(key, nonce, ciphertext, aad) {
  const params = aad
    ? { name: "AES-GCM", iv: toBytes(nonce), additionalData: enc.encode(aad) }
    : { name: "AES-GCM", iv: toBytes(nonce) };
  const plain = await crypto.subtle.decrypt(params, key, toBytes(ciphertext));
  return new Uint8Array(plain);
}

async function deriveKek(password, salt) {
  const base = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: 100_000 },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"],
  );
}

export function generateVaultKey() {
  return crypto.getRandomValues(new Uint8Array(32));
}

export async function wrapVaultKey(vaultKey, password, username) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const kek = await deriveKek(password, salt);
  const { nonce, ct } = await aesGcmEncrypt(kek, vaultKey, `edav/wrap/v1:${username}`);
  return {
    salt: b64uEncode(salt),
    wrappedKey: b64uEncode(ct),
    wrapNonce: b64uEncode(nonce),
  };
}

export async function unwrapVaultKey(userRow, password, username) {
  try {
    const kek = await deriveKek(password, b64uDecode(userRow.salt));
    return await aesGcmDecrypt(
      kek,
      b64uDecode(userRow.wrap_nonce),
      b64uDecode(userRow.wrapped_key),
      `edav/wrap/v1:${username}`,
    );
  } catch {
    // AES-GCM authentication failure indicates wrong password or tampered user row.
    return null;
  }
}

/**
 * Opens a per-request Vault session that pre-imports HMAC, HKDF base,
 * and path encryption keys once to minimize CPU overhead per request.
 */
export async function openVault(vaultKey) {
  const rawKey = toBytes(vaultKey);
  const emptySalt = new Uint8Array(0);
  const [hmacKey, hkdfBase] = await Promise.all([
    crypto.subtle.importKey("raw", rawKey, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
    importHkdfBase(rawKey),
  ]);
  const pathKey = await deriveAesKey(hkdfBase, emptySalt, "edav/path-key/v1");

  async function hmacHex(msg) {
    const sig = await crypto.subtle.sign("HMAC", hmacKey, enc.encode(msg));
    return toHex(sig);
  }

  return {
    rawKey,

    pathHash(path) {
      return hmacHex(`edav/path/v1:${path}`);
    },

    async encryptPath(path, pathHash) {
      const { nonce, ct } = await aesGcmEncrypt(
        pathKey,
        enc.encode(path),
        `edav/path-aad/v1:${pathHash}`,
      );
      return `${b64uEncode(nonce)}.${b64uEncode(ct)}`;
    },

    async decryptPath(stored, pathHash) {
      const dot = stored.indexOf(".");
      if (dot < 0) throw new Error("Malformed encrypted path");
      const nonce = b64uDecode(stored.slice(0, dot));
      const ct = b64uDecode(stored.slice(dot + 1));
      const plain = await aesGcmDecrypt(pathKey, nonce, ct, `edav/path-aad/v1:${pathHash}`);
      return dec.decode(plain);
    },

    async blobId(content) {
      const digest = await sha256Hex(content);
      return hmacHex(`edav/blob/v1:${digest}`);
    },

    async encryptBlob(blobId, content, isManifest = false) {
      const key = await deriveAesKey(hkdfBase, emptySalt, `edav/blob-key/v1:${blobId}`);
      const kind = isManifest ? "manifest" : "data";
      return aesGcmEncrypt(key, content, `edav/blob-aad/v1:${blobId}:${kind}`);
    },

    async decryptBlob(blobId, nonce, ciphertext, isManifest = false) {
      const key = await deriveAesKey(hkdfBase, emptySalt, `edav/blob-key/v1:${blobId}`);
      const kind = isManifest ? "manifest" : "data";
      return aesGcmDecrypt(key, nonce, ciphertext, `edav/blob-aad/v1:${blobId}:${kind}`);
    },

    versionHash({ prevHash, blobId, mtime, pathHash, size, chunked }) {
      return hmacHex(
        `edav/ver/v1:${prevHash || ""}|${blobId}|${mtime}|${pathHash}|${size}|${chunked ? 1 : 0}`,
      );
    },
  };
}
