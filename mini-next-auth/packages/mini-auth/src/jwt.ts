import jwt from "jsonwebtoken";

type Payload = {
  user: {
    id: string;
    email: string;
    role?: string;
  };
};

export function createToken(payload: Payload, secret: string) {
  return jwt.sign(payload, secret, {
    expiresIn: "1d", // 1 day session
  });
}

export function verifyToken(token: string, secret: string) {
  try {
    const decoded = jwt.verify(token, secret);
    return decoded as Payload;
  } catch (err) {
    return null;
  }
}

function toBase64(base64url: string) {
  const padding = (4 - (base64url.length % 4)) % 4;
  return (
    base64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padding)
  );
}

function decodeBase64(base64: string) {
  if (typeof atob === "function") {
    return atob(base64);
  }

  return Buffer.from(base64, "base64").toString("binary");
}

async function createHs256Signature(input: string, secret: string) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(input)
  );

  return Buffer.from(signature)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export async function verifyTokenEdge(token: string, secret: string) {
  try {
    const [headerPart, payloadPart, signaturePart] = token.split(".");

    if (!headerPart || !payloadPart || !signaturePart) {
      return null;
    }

    const header = JSON.parse(decodeBase64(toBase64(headerPart))) as {
      alg?: string;
    };

    if (header.alg !== "HS256") {
      return null;
    }

    const expectedSignature = await createHs256Signature(
      `${headerPart}.${payloadPart}`,
      secret
    );

    if (expectedSignature !== signaturePart) {
      return null;
    }

    const payload = JSON.parse(decodeBase64(toBase64(payloadPart))) as Payload & {
      exp?: number;
    };

    if (payload.exp && Date.now() >= payload.exp * 1000) {
      return null;
    }

    return payload;
  } catch {
    return null;
  }
}
