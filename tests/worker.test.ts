import { describe, expect, it } from "vitest";
import { handleRequest, type WorkerEnv } from "../src/worker";

async function signStripeWebhook(body: string, secret: string, ts: number): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(`${ts}.${body}`)));
  const hex = Array.from(sig)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `t=${ts},v1=${hex}`;
}

describe("Cloudflare Worker API", () => {
  it("reports health and plans without hardcoded secrets", async () => {
    const res = await handleRequest(new Request("https://crafence.pages.dev/api/health"), {});
    expect(res.status).toBe(200);
    const data = (await res.json()) as { ok: boolean; billingMode: string };
    expect(data.ok).toBe(true);
    expect(data.billingMode).toBe("pending_stripe_keys");

    const plansRes = await handleRequest(new Request("https://crafence.pages.dev/api/plans"), {});
    expect(plansRes.status).toBe(200);
  });

  it("validates leads and persists to KV when bound", async () => {
    const store = new Map<string, string>();
    const env: WorkerEnv = {
      LEADS_KV: {
        put: async (k, v) => {
          store.set(k, v);
        },
        get: async (k) => store.get(k) ?? null,
      },
    };
    const bad = await handleRequest(
      new Request("https://crafence.pages.dev/api/leads", {
        method: "POST",
        body: JSON.stringify({ email: "not-an-email" }),
      }),
      env
    );
    expect(bad.status).toBe(400);

    const good = await handleRequest(
      new Request("https://crafence.pages.dev/api/leads", {
        method: "POST",
        body: JSON.stringify({ email: "ciso@nordicedge.eu", org: "NordicEdge", plan: "enterprise" }),
      }),
      env
    );
    expect(good.status).toBe(201);
    expect(store.size).toBe(1);
  });

  it("returns 501 for /api/checkout when Stripe keys are absent", async () => {
    const res = await handleRequest(
      new Request("https://crafence.pages.dev/api/checkout", {
        method: "POST",
        body: JSON.stringify({ plan: "pro" }),
      }),
      {}
    );
    expect(res.status).toBe(501);
  });

  it("verifies Stripe webhook HMAC signature and issues Ed25519 license", async () => {
    const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const privJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
    const pubJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
    const store = new Map<string, string>();

    const env: WorkerEnv = {
      STRIPE_WEBHOOK_SECRET: "whsec_test_secret_12345",
      LICENSE_SIGNING_PRIVATE_KEY_JWK: JSON.stringify(privJwk),
      LICENSE_PUBLIC_KEY_JWK: JSON.stringify(pubJwk),
      LEADS_KV: {
        put: async (k, v) => {
          store.set(k, v);
        },
        get: async (k) => store.get(k) ?? null,
      },
    };

    const payload = JSON.stringify({
      id: "evt_test_1",
      type: "checkout.session.completed",
      data: {
        object: {
          id: "cs_test_123",
          customer_details: { email: "buyer@acme.eu" },
          metadata: { plan: "pro", org: "Acme IoT GmbH" },
        },
      },
    });

    const badRes = await handleRequest(
      new Request("https://crafence.pages.dev/api/webhook", {
        method: "POST",
        headers: { "Stripe-Signature": "t=123,v1=deadbeef" },
        body: payload,
      }),
      env
    );
    expect(badRes.status).toBe(400);

    const ts = Math.floor(Date.now() / 1000);
    const sig = await signStripeWebhook(payload, env.STRIPE_WEBHOOK_SECRET!, ts);
    const okRes = await handleRequest(
      new Request("https://crafence.pages.dev/api/webhook", {
        method: "POST",
        headers: { "Stripe-Signature": sig },
        body: payload,
      }),
      env
    );
    expect(okRes.status).toBe(200);
    const token = store.get("license:session:cs_test_123");
    expect(token).toMatch(/^CRAFENCE1\./);

    const verifyRes = await handleRequest(
      new Request("https://crafence.pages.dev/api/license/verify", {
        method: "POST",
        body: JSON.stringify({ token }),
      }),
      env
    );
    expect(verifyRes.status).toBe(200);
    const verified = (await verifyRes.json()) as { valid: boolean; payload: { org: string } };
    expect(verified.valid).toBe(true);
    expect(verified.payload.org).toBe("Acme IoT GmbH");
  });

  it("issues and reuses real Ed25519-signed 14-day evaluation keys", async () => {
    const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const privJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
    const pubJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
    const store = new Map<string, string>();
    const env: WorkerEnv = {
      LICENSE_SIGNING_PRIVATE_KEY_JWK: JSON.stringify(privJwk),
      LICENSE_PUBLIC_KEY_JWK: JSON.stringify(pubJwk),
      LEADS_KV: {
        put: async (k, v) => {
          store.set(k, v);
        },
        get: async (k) => store.get(k) ?? null,
      },
    };
    const r1 = await handleRequest(
      new Request("https://crafence.pages.dev/api/license/trial", {
        method: "POST",
        body: JSON.stringify({ email: "eng@example.eu", org: "Example GmbH" }),
      }),
      env
    );
    expect(r1.status).toBe(201);
    const d1 = (await r1.json()) as { ok: boolean; reused: boolean; token: string };
    expect(d1.ok).toBe(true);
    expect(d1.reused).toBe(false);
    expect(d1.token).toMatch(/^CRAFENCE1\./);

    const r2 = await handleRequest(
      new Request("https://crafence.pages.dev/api/license/trial", {
        method: "POST",
        body: JSON.stringify({ email: "eng@example.eu", org: "Example GmbH" }),
      }),
      env
    );
    expect(r2.status).toBe(200);
    const d2 = (await r2.json()) as { reused: boolean; token: string };
    expect(d2.reused).toBe(true);
    expect(d2.token).toBe(d1.token);
  });
});
