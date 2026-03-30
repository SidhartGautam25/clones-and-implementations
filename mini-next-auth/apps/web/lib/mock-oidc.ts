type MockAuthorizationRequest = {
  provider: string;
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

function randomValue() {
  return `${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

export function createMockAuthorizationCode(data: MockAuthorizationRequest) {
  const code = `code-${randomValue()}`;
  codeStore.set(code, data);
  return code;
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

  return {
    accessToken,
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
