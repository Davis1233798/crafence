# Stripe Live Billing & Ed25519 Licensing Setup (Cloudflare)

CRAFence ships with a real, production-hardened Cloudflare Workers / Pages Functions backend (`src/worker.ts` + `functions/api/[[path]].ts`). Until Stripe keys are added, `/api/checkout` transparently returns HTTP `501` — no fake charges or simulated receipts.

## 1. Generate an Ed25519 Signing Keypair (run locally, never commit the private key!)
```bash
node -e '
const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
console.log("PRIVATE_JWK=" + JSON.stringify(await crypto.subtle.exportKey("jwk", kp.privateKey)));
console.log("PUBLIC_JWK=" + JSON.stringify(await crypto.subtle.exportKey("jwk", kp.publicKey)));
' --input-type=module
```

## 2. Create Stripe Products & Prices
In your Stripe Dashboard (Test mode first, then Live):
- **Pro Annual:** `$490/yr` recurring → copy `price_...`
- **Team Annual:** `$1,990/yr` recurring → copy `price_...`
- **Air-Gapped Perpetual:** `$4,900` one-time → copy `price_...`

Add a Webhook Endpoint pointing to:
`https://<your-domain>/api/webhook`
Listening to: `checkout.session.completed`

## 3. Bind Cloudflare Secrets & KV
```bash
npx wrangler kv namespace create LEADS_KV
# Add the returned binding to wrangler.jsonc

npx wrangler secret put STRIPE_SECRET_KEY
npx wrangler secret put STRIPE_WEBHOOK_SECRET
npx wrangler secret put STRIPE_PRICE_PRO_YEARLY
npx wrangler secret put STRIPE_PRICE_TEAM_YEARLY
npx wrangler secret put STRIPE_PRICE_ENTERPRISE_PERPETUAL
npx wrangler secret put LICENSE_SIGNING_PRIVATE_KEY_JWK
npx wrangler secret put LICENSE_PUBLIC_KEY_JWK
```

## 4. Deploy Worker
```bash
npm run build:worker
npx wrangler deploy
```

## 5. Verify End-to-End
1. `GET https://<your-domain>/api/health` → expect `"billingMode": "stripe_configured"` and `"licensingConfigured": true`.
2. Trigger a test purchase via `POST /api/checkout` with `{"plan":"pro"}`.
3. Confirm Stripe webhook delivers `checkout.session.completed` with HTTP 200 and stores `license:session:<id>` in `LEADS_KV`.
4. Verify the issued `CRAFENCE1.*` token in the Pricing page **Offline Ed25519 License Key Activation** card or via `node ./cli/crafence.mjs license verify <token> --pubkey <raw-b64u>`.
