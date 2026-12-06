import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import worker from "../src/index.js";
import { hmacSha256, bytesToHex } from "../src/hmac.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "../../..");
const privHex = fs.readFileSync(path.join(rootDir, ".secrets/ed25519_private.hex"), "utf8").trim();

const baseEnv = {
  ED25519_PRIVATE_KEY_HEX: privHex,
  CREEM_WEBHOOK_SECRET: "whsec_creem_test_123",
  PADDLE_WEBHOOK_SECRET: "pdl_ntfset_test_456",
  STRIPE_WEBHOOK_SECRET: "whsec_stripe_test_789",
  PRO_PRODUCT_IDS: "prod_9yjVYZkzbsFd66lmtJZrH,prod_pqcguard_pro,pri_pqcguard_pro,price_pqcguard_pro",
  STUDIO_PRODUCT_IDS: "prod_2JpwHvnDxu3J0ZFQgOR9fI,prod_pqcguard_studio,pri_pqcguard_studio,price_pqcguard_studio",
};

test("GET /health reports all 3 MoR providers", async () => {
  const res = await worker.fetch(new Request("https://api.lichenagent.com/health"), baseEnv);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.deepEqual(body.providers, ["creem", "paddle", "stripe"]);
});

test("POST /webhooks/creem verifies HMAC and issues PQCG1 Pro license", async () => {
  const payload = JSON.stringify({
    eventType: "checkout.completed",
    object: {
      id: "ord_99887766",
      product_id: "prod_pqcguard_pro",
      customer: { email: "alice@example.com" },
    },
  });
  const sig = bytesToHex(await hmacSha256(baseEnv.CREEM_WEBHOOK_SECRET, payload));
  const req = new Request("https://api.lichenagent.com/webhooks/creem", {
    method: "POST",
    headers: { "creem-signature": sig },
    body: payload,
  });
  const res = await worker.fetch(req, baseEnv);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.ok, true);
  assert.equal(data.tier, "pro");
  assert.equal(data.seats, 1);
  assert.match(data.license_key, /^PQCG1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
});

test("POST /webhooks/paddle verifies ts:body HMAC and issues Studio 5-seat license", async () => {
  const ts = Math.floor(Date.now() / 1000);
  const payload = JSON.stringify({
    event_type: "transaction.completed",
    data: {
      id: "txn_studio_001",
      customer: { email: "sec@studio.dev" },
      custom_data: { org: "Nordic Crypto Audit" },
      items: [{ price: { id: "pri_pqcguard_studio" } }],
    },
  });
  const h1 = bytesToHex(await hmacSha256(baseEnv.PADDLE_WEBHOOK_SECRET, `${ts}:${payload}`));
  const req = new Request("https://api.lichenagent.com/webhooks/paddle", {
    method: "POST",
    headers: { "Paddle-Signature": `ts=${ts};h1=${h1}` },
    body: payload,
  });
  const res = await worker.fetch(req, baseEnv);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.tier, "studio");
  assert.equal(data.seats, 5);
  assert.match(data.license_key, /^PQCG1\./);
});

test("POST /webhooks/stripe verifies t.body HMAC and rejects forged signatures", async () => {
  const ts = Math.floor(Date.now() / 1000);
  const payload = JSON.stringify({
    type: "checkout.session.completed",
    data: {
      object: {
        id: "cs_live_12345678",
        customer_details: { email: "bob@rustlang.org" },
        metadata: { price_id: "price_pqcguard_pro" },
      },
    },
  });
  const v1 = bytesToHex(await hmacSha256(baseEnv.STRIPE_WEBHOOK_SECRET, `${ts}.${payload}`));
  const okRes = await worker.fetch(
    new Request("https://api.lichenagent.com/webhooks/stripe", {
      method: "POST",
      headers: { "Stripe-Signature": `t=${ts},v1=${v1}` },
      body: payload,
    }),
    baseEnv,
  );
  assert.equal(okRes.status, 200);

  const forgedRes = await worker.fetch(
    new Request("https://api.lichenagent.com/webhooks/stripe", {
      method: "POST",
      headers: { "Stripe-Signature": `t=${ts},v1=${"0".repeat(64)}` },
      body: payload,
    }),
    baseEnv,
  );
  assert.equal(forgedRes.status, 401);
});

test("POST /webhooks/creem maps live Studio product ID inside order.product to 5-seat studio", async () => {
  const payload = JSON.stringify({
    eventType: "checkout.completed",
    object: {
      id: "ch_live_studio_01",
      order: { id: "ord_live_studio_99", product: "prod_2JpwHvnDxu3J0ZFQgOR9fI" },
      customer: { email: "audit@example.org" },
    },
  });
  const sig = bytesToHex(await hmacSha256(baseEnv.CREEM_WEBHOOK_SECRET, payload));
  const res = await worker.fetch(
    new Request("https://api.lichenagent.com/webhooks/creem", {
      method: "POST",
      headers: { "creem-signature": sig },
      body: payload,
    }),
    baseEnv,
  );
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.ok, true);
  assert.equal(data.tier, "studio");
  assert.equal(data.seats, 5);
  assert.match(data.license_key, /^PQCG1\./);
});
