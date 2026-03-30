type MockAuthorizationRequest = {
  provider: string;
  nonce?: string;
  codeChallenge?: string;
  codeChallengeMethod?: string;
};

type MockTokenRecord = {
  subject: string;
  email: string;
  name: string;
  preferredUsername: string;
};

const codeStore = new Map<string, MockAuthorizationRequest>();
const tokenStore = new Map<string, MockTokenRecord>();
const KEY_ID = "mock-oidc-rs256";
const signingKeyPairPromise = crypto.subtle.generateKey(
  {
    name: "RSASSA-PKCS1-v1_5",
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: "SHA-256",
  },
  true,
  ["sign", "verify"]
);

function randomValue() {
  return `${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

export function createMockAuthorizationCode(data: MockAuthorizationRequest) {
  const code = `code-${randomValue()}`;
  codeStore.set(code, data);
  return code;
}

async function signJwt(payload: Record<string, unknown>) {
  const keyPair = await signingKeyPairPromise;
  const header = {
    alg: "RS256",
    kid: KEY_ID,
    typ: "JWT",
  };

  const signingInput = `${base64UrlEncode(
    Buffer.from(JSON.stringify(header))
  )}.${base64UrlEncode(Buffer.from(JSON.stringify(payload)))}`;

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    keyPair.privateKey,
    new TextEncoder().encode(signingInput)
  );

  return `${signingInput}.${base64UrlEncode(new Uint8Array(signature))}`;
}

function base64UrlEncode(buffer: Uint8Array) {
  return Buffer.from(buffer)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

async function createCodeChallenge(verifier: string) {
  const encoded = new TextEncoder().encode(verifier);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return base64UrlEncode(new Uint8Array(digest));
}

export async function exchangeMockAuthorizationCode(params: {
  code: string;
  codeVerifier?: string;
  clientId: string;
  issuer: string;
}) {
  const record = codeStore.get(params.code);

  if (!record) {
    return null;
  }

  if (record.codeChallenge) {
    if (!params.codeVerifier) {
      return null;
    }

    const derivedChallenge = await createCodeChallenge(params.codeVerifier);

    if (derivedChallenge !== record.codeChallenge) {
      return null;
    }
  }

  codeStore.delete(params.code);

  const accessToken = `access-${randomValue()}`;
  tokenStore.set(accessToken, {
    subject: "oidc-demo-user",
    email: "keycloak-demo@test.com",
    name: "Keycloak Demo User",
    preferredUsername: "keycloak-demo",
  });

  const now = Math.floor(Date.now() / 1000);
  const idToken = await signJwt({
    iss: params.issuer,
    aud: params.clientId,
    exp: now + 3600,
    iat: now,
    nonce: record.nonce,
    sub: "oidc-demo-user",
    email: "keycloak-demo@test.com",
    name: "Keycloak Demo User",
    preferred_username: "keycloak-demo",
  });

  return {
    accessToken,
    idToken,
    expiresIn: 3600,
    tokenType: "Bearer",
    scope: "openid profile email",
  };
}

export function getMockUserProfile(accessToken: string) {
  const record = tokenStore.get(accessToken);

  if (!record) {
    return null;
  }

  return {
    sub: record.subject,
    email: record.email,
    name: record.name,
    preferred_username: record.preferredUsername,
  };
}

export async function getMockJwks() {
  const keyPair = await signingKeyPairPromise;
  const publicJwk = (await crypto.subtle.exportKey(
    "jwk",
    keyPair.publicKey
  )) as JsonWebKey;

  return {
    keys: [
      {
        ...publicJwk,
        kid: KEY_ID,
        alg: "RS256",
        use: "sig",
      },
    ],
  };
}
