import { signLicenseToken, verifyLicenseToken } from "./engine/license";
import type { LicensePayload } from "./engine/types";

export interface WorkerEnv {
  ENVIRONMENT?: string;
  ALLOWED_ORIGINS?: string;
  STRIPE_SECRET_KEY?: string;
  STRIPE_WEBHOOK_SECRET?: string;
  STRIPE_PRICE_PRO_YEARLY?: string;
  STRIPE_PRICE_TEAM_YEARLY?: string;
  STRIPE_PRICE_ENTERPRISE_PERPETUAL?: string;
  LICENSE_SIGNING_PRIVATE_KEY_JWK?: string;
  LICENSE_PUBLIC_KEY_JWK?: string;
  APP_BASE_URL?: string;
  LEADS_KV?: {
    put(key: string, value: string): Promise<void>;
    get(key: string): Promise<string | null>;
  };
}

const MAX_BODY_BYTES = 64 * 1024;
const PLAN_CATALOG = {
  pro: {
    id: "pro",
    name: "CRAFence Pro (Annual)",
    amountCents: 49000,
    currency: "usd",
    maxProducts: 5,
    features: ["annex_vii", "annex_v", "csaf_20", "openvex_020", "cdx_16_vex", "srp_history"],
  },
  team: {
    id: "team",
    name: "CRAFence Team (Annual)",
    amountCents: 199000,
    currency: "usd",
    maxProducts: 9999,
    features: ["annex_vii", "annex_v", "csaf_20", "openvex_020", "cdx_16_vex", "srp_history", "ci_license", "policy_baselines"],
  },
  enterprise: {
    id: "enterprise",
    name: "CRAFence Air-Gapped Perpetual",
    amountCents: 490000,
    currency: "usd",
    maxProducts: 9999,
    features: ["annex_vii", "annex_v", "csaf_20", "openvex_020", "cdx_16_vex", "srp_history", "ci_license", "policy_baselines", "air_gapped_perpetual"],
  },
} as const;

type PaidPlanId = keyof typeof PLAN_CATALOG;

function logEvent(level: "info" | "warn" | "error", event: string, meta: Record<string, unknown> = {}): void {
  console.log(JSON.stringify({ ts: new Date().toISOString(), service: "crafence-api", level, event, ...meta }));
}

function corsHeaders(request: Request, env: WorkerEnv): Record<string, string> {
  const origin = request.headers.get("Origin") ?? "";
  const allowed = (env.ALLOWED_ORIGINS ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  const matched =
    allowed.includes(origin) || /^http:\/\/(?:127\.0\.0\.1|localhost):\d+$/.test(origin)
      ? origin
      : allowed[0] ?? "*";
  return {
    "Access-Control-Allow-Origin": matched,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Stripe-Signature",
    "Vary": "Origin",
  };
}

function jsonResponse(body: unknown, status: number, request: Request, env: WorkerEnv): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "no-store",
      ...corsHeaders(request, env),
    },
  });
}

async function readBoundedText(request: Request, limit = MAX_BODY_BYTES): Promise<string> {
  const lenHeader = Number(request.headers.get("Content-Length") ?? "0");
  if (lenHeader > limit) {
    throw new Error("PAYLOAD_TOO_LARGE");
  }
  const reader = request.body?.getReader();
  if (!reader) return "";
  const decoder = new TextDecoder();
  let total = 0;
  let out = "";
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel();
      throw new Error("PAYLOAD_TOO_LARGE");
    }
    out += decoder.decode(value, { stream: true });
  }
  out += decoder.decode();
  return out;
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) return new Uint8Array(0);
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length || a.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function verifyStripeSignature(rawBody: string, header: string, secret: string): Promise<boolean> {
  const pairs = header.split(",").map((p) => p.trim().split("="));
  const ts = pairs.find(([k]) => k === "t")?.[1];
  const sigs = pairs.filter(([k]) => k === "v1").map(([, v]) => v);
  if (!ts || sigs.length === 0) return false;

  const tsNum = Number.parseInt(ts, 10);
  if (!Number.isFinite(tsNum) || Math.abs(Math.floor(Date.now() / 1000) - tsNum) > 300) {
    return false;
  }

  const encoder = new TextEncoder();
  const keyData = encoder.encode(secret);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyData.buffer.slice(keyData.byteOffset, keyData.byteOffset + keyData.byteLength) as ArrayBuffer,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const payload = encoder.encode(`${ts}.${rawBody}`);
  const computed = new Uint8Array(
    await crypto.subtle.sign("HMAC", cryptoKey, payload.buffer.slice(payload.byteOffset, payload.byteOffset + payload.byteLength) as ArrayBuffer)
  );
  return sigs.some((sig) => constantTimeEqual(computed, hexToBytes(sig)));
}

function isValidEmail(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email.trim());
}

export async function handleRequest(request: Request, env: WorkerEnv): Promise<Response> {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders(request, env) });
  }

  const url = new URL(request.url);
  const route = url.pathname.replace(/\/+$/, "") || "/";

  if (route === "/api/health" && request.method === "GET") {
    return jsonResponse(
      {
        ok: true,
        service: "crafence-api",
        environment: env.ENVIRONMENT ?? "production",
        billingMode: env.STRIPE_SECRET_KEY ? "stripe_configured" : "pending_stripe_keys",
        licensingConfigured: Boolean(env.LICENSE_PUBLIC_KEY_JWK && env.LICENSE_SIGNING_PRIVATE_KEY_JWK),
        leadsStorage: env.LEADS_KV ? "kv" : "none",
      },
      200,
      request,
      env
    );
  }

  if (route === "/api/plans" && request.method === "GET") {
    return jsonResponse(
      {
        plans: Object.values(PLAN_CATALOG),
        stripeReady: Boolean(env.STRIPE_SECRET_KEY),
      },
      200,
      request,
      env
    );
  }

  if (route === "/api/leads" && request.method === "POST") {
    let raw: string;
    try {
      raw = await readBoundedText(request, 16 * 1024);
    } catch {
      return jsonResponse({ error: "Payload too large" }, 413, request, env);
    }

    let body: { email?: string; org?: string; plan?: string; products?: string; message?: string };
    try {
      body = JSON.parse(raw);
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400, request, env);
    }

    const email = (body.email ?? "").trim();
    if (!isValidEmail(email)) {
      return jsonResponse({ error: "Please provide a valid work email address." }, 400, request, env);
    }

    const leadId = crypto.randomUUID();
    const record = {
      id: leadId,
      email,
      org: (body.org ?? "").trim().slice(0, 120),
      plan: (body.plan ?? "pro").trim().slice(0, 40),
      products: (body.products ?? "").trim().slice(0, 40),
      message: (body.message ?? "").trim().slice(0, 500),
      createdAt: new Date().toISOString(),
    };

    if (env.LEADS_KV) {
      await env.LEADS_KV.put(`lead:${leadId}`, JSON.stringify(record));
      logEvent("info", "lead_stored", { leadId, plan: record.plan });
      return jsonResponse({ ok: true, id: leadId, persisted: true }, 201, request, env);
    }

    logEvent("info", "lead_received_ephemeral", { leadId, plan: record.plan });
    return jsonResponse(
      {
        ok: true,
        id: leadId,
        persisted: false,
        note: "Lead logged in Worker observability logs. Bind LEADS_KV for durable storage.",
      },
      202,
      request,
      env
    );
  }

  if (route === "/api/checkout" && request.method === "POST") {
    if (!env.STRIPE_SECRET_KEY) {
      return jsonResponse(
        {
          error: "Stripe billing is not yet configured on this deployment.",
          action: "Set STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET, and STRIPE_PRICE_* secrets via wrangler secret put.",
        },
        501,
        request,
        env
      );
    }

    let raw: string;
    try {
      raw = await readBoundedText(request, 8 * 1024);
    } catch {
      return jsonResponse({ error: "Payload too large" }, 413, request, env);
    }

    let body: { plan?: string; email?: string; org?: string };
    try {
      body = JSON.parse(raw);
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400, request, env);
    }

    const planKey = (body.plan ?? "") as PaidPlanId;
    const plan = PLAN_CATALOG[planKey];
    if (!plan) {
      return jsonResponse({ error: "Invalid plan id. Use pro, team, or enterprise." }, 400, request, env);
    }

    const priceId =
      planKey === "pro"
        ? env.STRIPE_PRICE_PRO_YEARLY
        : planKey === "team"
          ? env.STRIPE_PRICE_TEAM_YEARLY
          : env.STRIPE_PRICE_ENTERPRISE_PERPETUAL;
    if (!priceId) {
      return jsonResponse({ error: `Stripe price ID missing for plan ${planKey}.` }, 501, request, env);
    }

    const baseUrl = (env.APP_BASE_URL ?? url.origin).replace(/\/+$/, "");
    const form = new URLSearchParams({
      mode: planKey === "enterprise" ? "payment" : "subscription",
      "line_items[0][price]": priceId,
      "line_items[0][quantity]": "1",
      success_url: `${baseUrl}/?checkout=success&session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${baseUrl}/?checkout=cancel`,
      "metadata[plan]": planKey,
      "metadata[org]": (body.org ?? "").trim().slice(0, 100),
    });
    if (body.email && isValidEmail(body.email)) {
      form.set("customer_email", body.email.trim());
    }

    const stripeRes = await fetch("https://api.stripe.com/v1/checkout/sessions", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.STRIPE_SECRET_KEY}`,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: form.toString(),
    });
    const stripeData = (await stripeRes.json()) as { id?: string; url?: string; error?: { message?: string } };
    if (!stripeRes.ok || !stripeData.url) {
      logEvent("error", "stripe_checkout_failed", { status: stripeRes.status, planKey });
      return jsonResponse({ error: stripeData.error?.message ?? "Stripe Checkout creation failed." }, 502, request, env);
    }

    logEvent("info", "stripe_checkout_created", { sessionId: stripeData.id, planKey });
    return jsonResponse({ ok: true, id: stripeData.id, url: stripeData.url }, 200, request, env);
  }

  if (route === "/api/webhook" && request.method === "POST") {
    if (!env.STRIPE_WEBHOOK_SECRET) {
      return jsonResponse({ error: "STRIPE_WEBHOOK_SECRET not configured." }, 501, request, env);
    }
    const sigHeader = request.headers.get("Stripe-Signature") ?? "";
    let raw: string;
    try {
      raw = await readBoundedText(request, 256 * 1024);
    } catch {
      return jsonResponse({ error: "Payload too large" }, 413, request, env);
    }
    const valid = await verifyStripeSignature(raw, sigHeader, env.STRIPE_WEBHOOK_SECRET);
    if (!valid) {
      logEvent("warn", "stripe_webhook_invalid_signature");
      return jsonResponse({ error: "Invalid Stripe signature" }, 400, request, env);
    }

    const event = JSON.parse(raw) as {
      id: string;
      type: string;
      data?: {
        object?: {
          id?: string;
          customer_email?: string;
          customer_details?: { email?: string };
          metadata?: { plan?: string; org?: string };
        };
      };
    };

    if (event.type === "checkout.session.completed" && env.LICENSE_SIGNING_PRIVATE_KEY_JWK) {
      const obj = event.data?.object;
      const planKey = (obj?.metadata?.plan ?? "pro") as PaidPlanId;
      const plan = PLAN_CATALOG[planKey] ?? PLAN_CATALOG.pro;
      const email = obj?.customer_details?.email || obj?.customer_email || "";
      const expiresAt =
        planKey === "enterprise"
          ? "perpetual"
          : new Date(Date.now() + 366 * 24 * 3600 * 1000).toISOString();
      const payload: LicensePayload = {
        plan: plan.id,
        org: obj?.metadata?.org || email || "Customer",
        email,
        maxProducts: plan.maxProducts,
        issuedAt: new Date().toISOString(),
        expiresAt,
        licenseId: `cf-${crypto.randomUUID().slice(0, 12)}`,
        features: [...plan.features],
      };
      const privJwk = JSON.parse(env.LICENSE_SIGNING_PRIVATE_KEY_JWK) as JsonWebKey;
      const privKey = await crypto.subtle.importKey("jwk", privJwk, { name: "Ed25519" }, false, ["sign"]);
      const token = await signLicenseToken(payload, privKey);
      if (env.LEADS_KV && obj?.id) {
        await env.LEADS_KV.put(`license:session:${obj.id}`, token);
      }
      logEvent("info", "license_issued", { licenseId: payload.licenseId, plan: payload.plan, eventId: event.id });
      return jsonResponse({ received: true, licenseIssued: true, licenseId: payload.licenseId }, 200, request, env);
    }

    logEvent("info", "stripe_webhook_received", { eventType: event.type, eventId: event.id });
    return jsonResponse({ received: true, licenseIssued: false }, 200, request, env);
  }

  if (route === "/api/license/trial" && request.method === "POST") {
    if (!env.LICENSE_SIGNING_PRIVATE_KEY_JWK) {
      return jsonResponse({ error: "Ed25519 trial signing key is not configured on this deployment." }, 501, request, env);
    }
    let raw: string;
    try {
      raw = await readBoundedText(request, 8 * 1024);
    } catch {
      return jsonResponse({ error: "Payload too large" }, 413, request, env);
    }
    let body: { email?: string; org?: string };
    try {
      body = JSON.parse(raw);
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400, request, env);
    }
    const email = (body.email ?? "").trim().toLowerCase();
    if (!isValidEmail(email)) {
      return jsonResponse({ error: "Please enter a valid work email for your 14-day evaluation key." }, 400, request, env);
    }
    const org = (body.org ?? "").trim().slice(0, 120) || email.split("@")[1] || "Evaluation Org";
    const keySlug = `trial:${email}`;
    if (env.LEADS_KV) {
      const existing = await env.LEADS_KV.get(keySlug);
      if (existing) {
        const parsed = JSON.parse(existing) as { token: string; expiresAt: string; licenseId: string };
        return jsonResponse({ ok: true, reused: true, ...parsed }, 200, request, env);
      }
    }
    const issuedAt = new Date().toISOString();
    const expiresAt = new Date(Date.now() + 14 * 24 * 3600 * 1000).toISOString();
    const payload: LicensePayload = {
      plan: "pro",
      org,
      email,
      maxProducts: 5,
      issuedAt,
      expiresAt,
      licenseId: `cf-trial-${crypto.randomUUID().slice(0, 8)}`,
      features: ["trial_eval", "annex_vii", "annex_v", "csaf_20", "openvex_020", "cdx_16_vex", "srp_history"],
    };
    const privJwk = JSON.parse(env.LICENSE_SIGNING_PRIVATE_KEY_JWK) as JsonWebKey;
    const privKey = await crypto.subtle.importKey("jwk", privJwk, { name: "Ed25519" }, false, ["sign"]);
    const token = await signLicenseToken(payload, privKey);
    if (env.LEADS_KV) {
      await env.LEADS_KV.put(keySlug, JSON.stringify({ token, expiresAt, licenseId: payload.licenseId, org, email, issuedAt }));
    }
    logEvent("info", "trial_license_issued", { licenseId: payload.licenseId, expiresAt });
    return jsonResponse({ ok: true, reused: false, token, expiresAt, licenseId: payload.licenseId, payload }, 201, request, env);
  }

  if (route === "/api/license/verify" && request.method === "POST") {
    let raw: string;
    try {
      raw = await readBoundedText(request, 8 * 1024);
    } catch {
      return jsonResponse({ error: "Payload too large" }, 413, request, env);
    }
    let body: { token?: string; publicKey?: string | JsonWebKey };
    try {
      body = JSON.parse(raw);
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400, request, env);
    }
    const pub = body.publicKey || (env.LICENSE_PUBLIC_KEY_JWK ? (JSON.parse(env.LICENSE_PUBLIC_KEY_JWK) as JsonWebKey) : undefined);
    const result = await verifyLicenseToken(body.token ?? "", pub);
    return jsonResponse(result, result.valid ? 200 : 400, request, env);
  }

  return jsonResponse({ error: "Not found", route }, 404, request, env);
}

export default {
  fetch: handleRequest,
};
