/**
 * Constant-time HMAC-SHA256 webhook signature verifiers for Creem, Paddle, and Stripe.
 * Zero third-party dependencies — WebCrypto API native (Cloudflare Workers + Node 22).
 */

function hexToBytes(hex) {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) return null;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function timingSafeEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export async function hmacSha256(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return new Uint8Array(sig);
}

/**
 * Creem webhook verification: header `creem-signature` = hex(HMAC-SHA256(secret, rawBody))
 */
export async function verifyCreemSignature(rawBody, signatureHeader, secret) {
  if (!signatureHeader || !secret) return false;
  const expected = await hmacSha256(secret, rawBody);
  const provided = hexToBytes(signatureHeader);
  return timingSafeEqual(expected, provided);
}

/**
 * Paddle webhook verification: header `Paddle-Signature: ts=<unix>;h1=<hex>`
 * Signed payload: `${ts}:${rawBody}`
 */
export async function verifyPaddleSignature(rawBody, signatureHeader, secret, nowSec = Math.floor(Date.now() / 1000)) {
  if (!signatureHeader || !secret) return false;
  const parts = Object.fromEntries(
    signatureHeader.split(";").map((kv) => {
      const [k, v] = kv.trim().split("=");
      return [k, v];
    }),
  );
  const ts = Number(parts.ts);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > 300) return false;
  const provided = hexToBytes(parts.h1 || "");
  const expected = await hmacSha256(secret, `${parts.ts}:${rawBody}`);
  return timingSafeEqual(expected, provided);
}

/**
 * Stripe webhook verification: header `Stripe-Signature: t=<unix>,v1=<hex>`
 * Signed payload: `${t}.${rawBody}`
 */
export async function verifyStripeSignature(rawBody, signatureHeader, secret, nowSec = Math.floor(Date.now() / 1000)) {
  if (!signatureHeader || !secret) return false;
  let tsStr = null;
  const v1Sigs = [];
  for (const part of signatureHeader.split(",")) {
    const [k, v] = part.trim().split("=");
    if (k === "t") tsStr = v;
    if (k === "v1" && v) v1Sigs.push(v);
  }
  const ts = Number(tsStr);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > 300 || v1Sigs.length === 0) {
    return false;
  }
  const expected = await hmacSha256(secret, `${tsStr}.${rawBody}`);
  return v1Sigs.some((sigHex) => timingSafeEqual(expected, hexToBytes(sigHex)));
}
