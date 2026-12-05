/**
 * Offline Ed25519 license signer byte-compatible with `crates/pqcguard-core/src/license.rs`.
 * Token format: PQCG1.<base64url_no_pad(compact_json)>.<base64url_no_pad(ed25519_sig_64B)>
 */

// RFC 8410 ASN.1 PKCS#8 prefix for a 32-byte Ed25519 private seed
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

function base64UrlEncode(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function hexToBytes(hex) {
  const clean = hex.trim().toLowerCase();
  if (clean.length !== 64 || !/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error("ED25519_PRIVATE_KEY_HEX must be 64 hex chars (32-byte seed)");
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export async function signOfflineLicense({ privKeyHex, tier, holder, orderId, org = null, iat = Math.floor(Date.now() / 1000) }) {
  const normalizedTier = tier === "studio" ? "studio" : "pro";
  const seats = normalizedTier === "studio" ? 5 : 1;

  const payload = {
    v: 1,
    tier: normalizedTier,
    seats,
    id: orderId,
    holder: String(holder || "anonymous@buyer").trim(),
    iat: Number(iat),
  };
  if (org && String(org).trim()) {
    payload.org = String(org).trim();
  }

  const enc = new TextEncoder();
  const payloadBytes = enc.encode(JSON.stringify(payload));
  const payloadB64 = base64UrlEncode(payloadBytes);
  const signingInput = `PQCG1.${payloadB64}`;

  const seed = hexToBytes(privKeyHex);
  const pkcs8 = new Uint8Array(ED25519_PKCS8_PREFIX.length + seed.length);
  pkcs8.set(ED25519_PKCS8_PREFIX, 0);
  pkcs8.set(seed, ED25519_PKCS8_PREFIX.length);

  const key = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8,
    { name: "Ed25519" },
    false,
    ["sign"],
  );
  const sigBuf = await crypto.subtle.sign("Ed25519", key, enc.encode(signingInput));
  const sigB64 = base64UrlEncode(new Uint8Array(sigBuf));

  return {
    license_key: `${signingInput}.${sigB64}`,
    payload,
  };
}
