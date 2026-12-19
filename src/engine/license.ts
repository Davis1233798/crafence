import type { LicensePayload, LicenseVerificationResult } from "./types";

/**
 * Default CRAFence public verification key (SPKI raw Ed25519 base64url).
 * Operators deploying self-hosted billing replace this via VITE_CRAFENCE_PUBLIC_KEY
 * or pass an explicit public key JWK/base64url into verifyLicenseToken().
 */
export const DEFAULT_LICENSE_PUBLIC_KEY_B64U = "NUNVg08x_-PGDHrbMvTPv6-vgHJYcp_yHbRUt5tglS8";

function base64UrlToBytes(input: string): Uint8Array {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  if (typeof atob === "function") {
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  return new Uint8Array(Buffer.from(padded, "base64"));
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  if (typeof btoa === "function") {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }
  return Buffer.from(bytes).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

/**
 * Sign a CRAFence offline license token using an Ed25519 PKCS#8 / JWK private key.
 * Token format: `CRAFENCE1.<base64url(jsonPayload)>.<base64url(ed25519Sig)>`
 */
export async function signLicenseToken(payload: LicensePayload, privateKey: CryptoKey): Promise<string> {
  const encoder = new TextEncoder();
  const payloadBytes = encoder.encode(JSON.stringify(payload));
  const payloadB64u = bytesToBase64Url(payloadBytes);
  const signingInput = encoder.encode(`CRAFENCE1.${payloadB64u}`);
  const signature = await crypto.subtle.sign({ name: "Ed25519" }, privateKey, toArrayBuffer(signingInput));
  const sigB64u = bytesToBase64Url(new Uint8Array(signature));
  return `CRAFENCE1.${payloadB64u}.${sigB64u}`;
}

/**
 * Verify a CRAFence offline license token using Web Crypto Ed25519.
 * Works identically in browsers, Node 20+, and Cloudflare Workers.
 */
export async function verifyLicenseToken(
  token: string,
  publicKeyInput?: CryptoKey | JsonWebKey | string,
  nowIso = new Date().toISOString()
): Promise<LicenseVerificationResult> {
  const trimmed = token.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 3 || parts[0] !== "CRAFENCE1") {
    return { valid: false, expired: false, payload: null, reason: "Invalid token format. Expected CRAFENCE1.<payload>.<signature>." };
  }

  let payload: LicensePayload;
  try {
    const raw = new TextDecoder().decode(base64UrlToBytes(parts[1]));
    payload = JSON.parse(raw) as LicensePayload;
    if (!payload.plan || !payload.org || !payload.licenseId) {
      return { valid: false, expired: false, payload: null, reason: "Token payload missing required license claims." };
    }
  } catch {
    return { valid: false, expired: false, payload: null, reason: "Malformed base64url JSON payload." };
  }

  const keySource = publicKeyInput || DEFAULT_LICENSE_PUBLIC_KEY_B64U;
  if (!keySource) {
    return {
      valid: false,
      expired: false,
      payload: null,
      reason: "No Ed25519 verification public key configured on this deployment. Configure LICENSE_PUBLIC_KEY_JWK or supply a public key.",
    };
  }

  try {
    let cryptoKey: CryptoKey;
    if (typeof keySource === "string") {
      cryptoKey = await crypto.subtle.importKey(
        "raw",
        toArrayBuffer(base64UrlToBytes(keySource)),
        { name: "Ed25519" },
        false,
        ["verify"]
      );
    } else if (typeof keySource === "object" && "kty" in keySource) {
      cryptoKey = await crypto.subtle.importKey("jwk", keySource as JsonWebKey, { name: "Ed25519" }, false, ["verify"]);
    } else {
      cryptoKey = keySource as CryptoKey;
    }

    const encoder = new TextEncoder();
    const signingInput = encoder.encode(`CRAFENCE1.${parts[1]}`);
    const sigBytes = base64UrlToBytes(parts[2]);
    const ok = await crypto.subtle.verify({ name: "Ed25519" }, cryptoKey, toArrayBuffer(sigBytes), toArrayBuffer(signingInput));
    if (!ok) {
      return { valid: false, expired: false, payload: null, reason: "Ed25519 signature verification failed." };
    }
  } catch (err) {
    return {
      valid: false,
      expired: false,
      payload: null,
      reason: `Crypto verification error: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const isPerpetual = payload.expiresAt === "perpetual";
  const expired = !isPerpetual && Date.parse(nowIso) > Date.parse(payload.expiresAt);
  return {
    valid: !expired,
    expired,
    payload,
    reason: expired ? `License expired on ${payload.expiresAt}.` : undefined,
  };
}
