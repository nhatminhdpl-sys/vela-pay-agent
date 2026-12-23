/**
 * WebCrypto HMAC-SHA256 Webhook Signature Verifier.
 * Supports raw hex, `sha256=<hex>`, base64, and Stripe-style `t=<ts>,v1=<hex>` headers.
 * Constant-time byte comparison; zero external dependencies.
 */

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function timingSafeEqualStrings(a, b) {
  const enc = new TextEncoder();
  const bufA = enc.encode(a);
  const bufB = enc.encode(b);
  const maxLen = Math.max(bufA.length, bufB.length);
  let diff = bufA.length ^ bufB.length;
  for (let i = 0; i < maxLen; i += 1) {
    const byteA = i < bufA.length ? bufA[i] : 0;
    const byteB = i < bufB.length ? bufB[i] : 0;
    diff |= byteA ^ byteB;
  }
  return diff === 0;
}

function parseSignatureHeader(headerValue) {
  const trimmed = headerValue.trim();
  if (/^t=\d+/.test(trimmed) && trimmed.includes("v1=")) {
    const parts = trimmed.split(",").map((p) => p.trim());
    const tPart = parts.find((p) => p.startsWith("t="));
    const v1Parts = parts
      .filter((p) => p.startsWith("v1="))
      .map((p) => p.slice(3).toLowerCase());
    const timestamp = tPart ? Number.parseInt(tPart.slice(2), 10) : null;
    return { scheme: "timestamped-v1", timestamp, candidatesHex: v1Parts, raw: trimmed };
  }
  if (/^sha256=/i.test(trimmed)) {
    return {
      scheme: "sha256-hex",
      timestamp: null,
      candidatesHex: [trimmed.slice(7).toLowerCase()],
      raw: trimmed
    };
  }
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return {
      scheme: "raw-hex",
      timestamp: null,
      candidatesHex: [trimmed.toLowerCase()],
      raw: trimmed
    };
  }
  return {
    scheme: "base64",
    timestamp: null,
    candidatesBase64: [trimmed],
    raw: trimmed
  };
}

/**
 * Compute HMAC-SHA256 using WebCrypto `crypto.subtle`.
 * @param {string} secret
 * @param {string} message
 */
export async function computeHmacSha256(secret, message) {
  const enc = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuffer = await globalThis.crypto.subtle.sign("HMAC", key, enc.encode(message));
  const sigBytes = new Uint8Array(sigBuffer);
  return {
    hex: bytesToHex(sigBytes),
    base64: bytesToBase64(sigBytes)
  };
}

/**
 * Verify a webhook signature deterministically.
 * @param {{
 *   payload: string,
 *   secret: string,
 *   signature: string,
 *   toleranceSeconds?: number,
 *   nowEpochSeconds?: number
 * }} input
 */
export async function verifyWebhookHmac(input) {
  if (!input || typeof input.payload !== "string" || typeof input.secret !== "string" || typeof input.signature !== "string") {
    throw new Error("Input must provide 'payload', 'secret', and 'signature' strings.");
  }
  if (input.secret.length === 0) {
    throw new Error("Webhook secret must not be empty.");
  }
  if (input.signature.trim().length === 0) {
    throw new Error("Webhook signature must not be empty.");
  }

  const parsed = parseSignatureHeader(input.signature);
  const signedMessage =
    parsed.scheme === "timestamped-v1" && parsed.timestamp !== null
      ? `${parsed.timestamp}.${input.payload}`
      : input.payload;

  const computed = await computeHmacSha256(input.secret, signedMessage);

  let signatureMatch = false;
  if (parsed.candidatesHex) {
    for (const candidate of parsed.candidatesHex) {
      if (timingSafeEqualStrings(candidate, computed.hex)) {
        signatureMatch = true;
      }
    }
  } else if (parsed.candidatesBase64) {
    for (const candidate of parsed.candidatesBase64) {
      if (timingSafeEqualStrings(candidate, computed.base64)) {
        signatureMatch = true;
      }
    }
  }

  let replayCheck = { checked: false, withinTolerance: true, ageSeconds: null };
  if (parsed.timestamp !== null && typeof input.toleranceSeconds === "number") {
    const nowSec =
      typeof input.nowEpochSeconds === "number"
        ? input.nowEpochSeconds
        : Math.floor(Date.now() / 1000);
    const ageSeconds = Math.abs(nowSec - parsed.timestamp);
    replayCheck = {
      checked: true,
      withinTolerance: ageSeconds <= input.toleranceSeconds,
      ageSeconds,
      toleranceSeconds: input.toleranceSeconds
    };
  }

  return {
    algorithm: "HMAC-SHA256 (WebCrypto crypto.subtle)",
    scheme: parsed.scheme,
    verified: signatureMatch && replayCheck.withinTolerance,
    signatureMatch,
    replayCheck,
    expected: {
      hex: computed.hex,
      sha256Prefixed: `sha256=${computed.hex}`,
      base64: computed.base64
    }
  };
}
