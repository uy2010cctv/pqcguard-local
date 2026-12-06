import {
  verifyCreemSignature,
  verifyPaddleSignature,
  verifyStripeSignature,
} from "./hmac.js";
import { signOfflineLicense } from "./license.js";

function jsonResp(body, status = 200) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

function resolveTier(productId, env) {
  const studioIds = String(env.STUDIO_PRODUCT_IDS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (productId && studioIds.includes(String(productId).trim())) {
    return "studio";
  }
  return "pro";
}

function normalizeOrderEvent(provider, event, env) {
  if (provider === "creem") {
    const obj = event.object || event.data || event;
    const eventType = event.eventType || event.type || "";
    if (!["checkout.completed", "order.paid"].includes(eventType)) {
      return { ignored: true, reason: `Unhandled Creem event: ${eventType}` };
    }
    const productId =
      (typeof obj.product === "string" ? obj.product : obj.product?.id) ||
      (typeof obj.order?.product === "string" ? obj.order.product : obj.order?.product?.id) ||
      obj.product_id ||
      "";
    return {
      ignored: false,
      orderId: `PG-CR-${String(obj.order?.id || obj.id || Date.now()).slice(-8).toUpperCase()}`,
      holder: obj.customer?.email || obj.email || "buyer@creem.io",
      org: obj.metadata?.org || null,
      tier: resolveTier(productId, env),
    };
  }

  if (provider === "paddle") {
    const eventType = event.event_type || "";
    if (!["transaction.completed", "transaction.paid"].includes(eventType)) {
      return { ignored: true, reason: `Unhandled Paddle event: ${eventType}` };
    }
    const data = event.data || {};
    const firstItem = (data.items && data.items[0]) || {};
    const productId = firstItem.price?.id || firstItem.product?.id || "";
    return {
      ignored: false,
      orderId: `PG-PD-${String(data.id || Date.now()).slice(-8).toUpperCase()}`,
      holder: data.customer?.email || data.custom_data?.email || "buyer@paddle.com",
      org: data.custom_data?.org || null,
      tier: resolveTier(productId, env),
    };
  }

  if (provider === "stripe") {
    const eventType = event.type || "";
    if (eventType !== "checkout.session.completed") {
      return { ignored: true, reason: `Unhandled Stripe event: ${eventType}` };
    }
    const obj = event.data?.object || {};
    const productId = obj.metadata?.price_id || obj.metadata?.product_id || "";
    return {
      ignored: false,
      orderId: `PG-ST-${String(obj.id || Date.now()).slice(-8).toUpperCase()}`,
      holder: obj.customer_details?.email || obj.customer_email || "buyer@stripe.com",
      org: obj.metadata?.org || null,
      tier: resolveTier(productId, env),
    };
  }

  return { ignored: true, reason: "Unknown provider" };
}

async function sendLicenseEmailIfConfigured(env, { holder, licenseKey, tier, orderId }) {
  if (!env.RESEND_API_KEY || !holder || !holder.includes("@")) return { sent: false };
  const resp = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      authorization: `Bearer ${env.RESEND_API_KEY}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({
      from: env.FROM_EMAIL || "licenses@lichenagent.com",
      to: [holder],
      subject: `Your PQCGuard Local (${tier.toUpperCase()}) Offline License Key — ${orderId}`,
      text: [
        `Thank you for purchasing PQCGuard Local by LichenAgent (${tier.toUpperCase()}).`,
        "",
        `Order ID: ${orderId}`,
        `Offline Ed25519 License Key:`,
        licenseKey,
        "",
        "Activation (100% offline, zero network calls):",
        "1. Browser Extension / Offline Web App: open Verify & License -> paste the key above.",
        "2. Desktop App / CLI: run `pqcguard license activate \"<KEY>\"`.",
        "",
        "Keep this email as your receipt and backup key. We do not store any audit data.",
      ].join("\n"),
    }),
  });
  return { sent: resp.ok, status: resp.status };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResp({
        ok: true,
        service: "pqcguard-license-worker",
        version: "1.2.0",
        providers: ["creem", "paddle", "stripe"],
        signing_key_configured: Boolean(env.ED25519_PRIVATE_KEY_HEX),
        webhooks_configured: {
          creem: Boolean(env.CREEM_WEBHOOK_SECRET),
          paddle: Boolean(env.PADDLE_WEBHOOK_SECRET),
          stripe: Boolean(env.STRIPE_WEBHOOK_SECRET),
        },
        email_configured: Boolean(env.RESEND_API_KEY),
      });
    }

    if (request.method !== "POST") {
      return jsonResp({ ok: false, error: "Method not allowed" }, 405);
    }

    const match = url.pathname.match(/^\/webhooks\/(creem|paddle|stripe)$/);
    if (!match) {
      return jsonResp({ ok: false, error: "Unknown endpoint" }, 404);
    }
    const provider = match[1];
    const rawBody = await request.text();

    let verified = false;
    if (provider === "creem") {
      verified = await verifyCreemSignature(
        rawBody,
        request.headers.get("creem-signature"),
        env.CREEM_WEBHOOK_SECRET,
      );
    } else if (provider === "paddle") {
      verified = await verifyPaddleSignature(
        rawBody,
        request.headers.get("paddle-signature") || request.headers.get("Paddle-Signature"),
        env.PADDLE_WEBHOOK_SECRET,
      );
    } else if (provider === "stripe") {
      verified = await verifyStripeSignature(
        rawBody,
        request.headers.get("stripe-signature") || request.headers.get("Stripe-Signature"),
        env.STRIPE_WEBHOOK_SECRET,
      );
    }

    if (!verified) {
      return jsonResp({ ok: false, error: `Invalid ${provider} webhook signature` }, 401);
    }

    let event;
    try {
      event = JSON.parse(rawBody);
    } catch {
      return jsonResp({ ok: false, error: "Malformed JSON payload" }, 400);
    }

    const order = normalizeOrderEvent(provider, event, env);
    if (order.ignored) {
      return jsonResp({ ok: true, ignored: true, reason: order.reason }, 200);
    }

    if (!env.ED25519_PRIVATE_KEY_HEX) {
      return jsonResp({ ok: false, error: "Server missing ED25519_PRIVATE_KEY_HEX secret" }, 500);
    }

    const issued = await signOfflineLicense({
      privKeyHex: env.ED25519_PRIVATE_KEY_HEX,
      tier: order.tier,
      holder: order.holder,
      orderId: order.orderId,
      org: order.org,
    });

    const email = await sendLicenseEmailIfConfigured(env, {
      holder: order.holder,
      licenseKey: issued.license_key,
      tier: order.tier,
      orderId: order.orderId,
    });

    return jsonResp({
      ok: true,
      provider,
      order_id: order.orderId,
      tier: issued.payload.tier,
      seats: issued.payload.seats,
      license_key: issued.license_key,
      email_dispatched: email.sent,
    });
  },
};
