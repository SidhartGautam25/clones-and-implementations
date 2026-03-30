type JwtHeader = {
  alg?: string;
  kid?: string;
};

type JwtPayload = {
  iss?: string;
  aud?: string | string[];
  exp?: number;
  nonce?: string;
  [key: string]: unknown;
};

type Jwk = JsonWebKey & {
  kid?: string;
};

function fromBase64Url(input: string) {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padding = (4 - (normalized.length % 4)) % 4;
  const base64 = normalized + "=".repeat(padding);
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);

  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }

  return bytes;
}

function decodeJwtPart<T>(value: string): T {
  return JSON.parse(new TextDecoder().decode(fromBase64Url(value))) as T;
}

async function fetchJwk(jwksUri: string, kid?: string) {
  const res = await fetch(jwksUri);

  if (!res.ok) {
    throw new Error(`Failed to load JWKS with status ${res.status}`);
  }

  const json = (await res.json()) as { keys?: Jwk[] };
  const keys = json.keys ?? [];

  return kid ? keys.find((key) => key.kid === kid) ?? null : keys[0] ?? null;
}

async function verifyRs256Signature(params: {
  signingInput: string;
  signature: string;
  jwk: Jwk;
}) {
  const key = await crypto.subtle.importKey(
    "jwk",
    params.jwk,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256",
    },
    false,
    ["verify"]
  );

  return crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    fromBase64Url(params.signature),
    new TextEncoder().encode(params.signingInput)
  );
}

export async function validateIdToken(params: {
  idToken: string;
  clientId: string;
  issuer?: string;
  nonce?: string;
  jwksUri?: string;
}) {
  const [encodedHeader, encodedPayload, encodedSignature] =
    params.idToken.split(".");

  if (!encodedHeader || !encodedPayload || !encodedSignature) {
    throw new Error("Invalid ID token format");
  }

  const header = decodeJwtPart<JwtHeader>(encodedHeader);
  const payload = decodeJwtPart<JwtPayload>(encodedPayload);

  if (params.issuer && payload.iss !== params.issuer) {
    throw new Error("Invalid token issuer");
  }

  const audience = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!audience.includes(params.clientId)) {
    throw new Error("Invalid token audience");
  }

  if (!payload.exp || payload.exp * 1000 <= Date.now()) {
    throw new Error("Expired ID token");
  }

  if (params.nonce && payload.nonce !== params.nonce) {
    throw new Error("Invalid ID token nonce");
  }

  if (params.jwksUri && header.alg === "RS256") {
    const jwk = await fetchJwk(params.jwksUri, header.kid);

    if (!jwk) {
      throw new Error("Unable to find signing key");
    }

    const isValid = await verifyRs256Signature({
      signingInput: `${encodedHeader}.${encodedPayload}`,
      signature: encodedSignature,
      jwk,
    });

    if (!isValid) {
      throw new Error("Invalid ID token signature");
    }
  }

  return payload;
}
