import { MiniKeycloakConfig, MiniKeycloakUser } from "./types.js";

type AuthorizationRecord = {
  nonce?: string;
  codeChallenge?: string;
  codeChallengeMethod?: string;
};

type TokenRecord = MiniKeycloakUser;

const authorizationCodes = new Map<string, AuthorizationRecord>();
const accessTokens = new Map<string, TokenRecord>();
const KEY_ID = "mini-keycloak-rs256";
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

function defaultUser(): MiniKeycloakUser {
  return {
    sub: "mini-keycloak-user",
    email: "keycloak-demo@test.com",
    name: "Keycloak Demo User",
    preferredUsername: "keycloak-demo",
  };
}

function randomValue(prefix: string) {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

function base64UrlEncode(bytes: Uint8Array) {
  const base64 = btoa(String.fromCharCode(...bytes));
  return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function sha256(value: string) {
  const encoded = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return base64UrlEncode(new Uint8Array(digest));
}

async function signJwt(payload: Record<string, unknown>) {
  const keyPair = await signingKeyPairPromise;
  const encoder = new TextEncoder();
  const header = {
    alg: "RS256",
    kid: KEY_ID,
    typ: "JWT",
  };

  const encodedHeader = base64UrlEncode(
    encoder.encode(JSON.stringify(header))
  );
  const encodedPayload = base64UrlEncode(
    encoder.encode(JSON.stringify(payload))
  );
  const signingInput = `${encodedHeader}.${encodedPayload}`;

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    keyPair.privateKey,
    encoder.encode(signingInput)
  );

  return `${signingInput}.${base64UrlEncode(new Uint8Array(signature))}`;
}

async function exportJwks() {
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

function buildIssuer(origin: string, config: MiniKeycloakConfig) {
  const basePath = config.issuerPath ?? "/api/mock-oidc";
  const normalizedPath = basePath.startsWith("/") ? basePath : `/${basePath}`;
  return `${origin}${normalizedPath}`;
}

export function createMiniKeycloak(config: MiniKeycloakConfig = {}) {
  const user = config.defaultUser ?? defaultUser();
  const clientId = config.clientId ?? "mini-auth-demo-client";

  return {
    async authorize(req: Request) {
      const url = new URL(req.url);
      const redirectUri = url.searchParams.get("redirect_uri");
      const state = url.searchParams.get("state");

      if (!redirectUri) {
        return new Response("Missing redirect_uri", { status: 400 });
      }

      const code = randomValue("code");
      authorizationCodes.set(code, {
        nonce: url.searchParams.get("nonce") ?? undefined,
        codeChallenge: url.searchParams.get("code_challenge") ?? undefined,
        codeChallengeMethod:
          url.searchParams.get("code_challenge_method") ?? undefined,
      });

      const callbackUrl = new URL(redirectUri);
      callbackUrl.searchParams.set("code", code);

      if (state) {
        callbackUrl.searchParams.set("state", state);
      }

      return Response.redirect(callbackUrl);
    },

    async token(req: Request) {
      const body = await req.text();
      const params = new URLSearchParams(body);
      const code = params.get("code");

      if (!code) {
        return Response.json({ error: "invalid_request" }, { status: 400 });
      }

      const record = authorizationCodes.get(code);
      if (!record) {
        return Response.json({ error: "invalid_grant" }, { status: 400 });
      }

      if (record.codeChallenge) {
        const codeVerifier = params.get("code_verifier");

        if (!codeVerifier) {
          return Response.json({ error: "invalid_grant" }, { status: 400 });
        }

        const expectedChallenge = await sha256(codeVerifier);
        if (expectedChallenge !== record.codeChallenge) {
          return Response.json({ error: "invalid_grant" }, { status: 400 });
        }
      }

      authorizationCodes.delete(code);

      const accessToken = randomValue("access");
      accessTokens.set(accessToken, user);

      const now = Math.floor(Date.now() / 1000);
      const issuer = buildIssuer(new URL(req.url).origin, config);
      const idToken = await signJwt({
        iss: issuer,
        aud: params.get("client_id") ?? clientId,
        exp: now + 3600,
        iat: now,
        nonce: record.nonce,
        sub: user.sub,
        email: user.email,
        name: user.name,
        preferred_username: user.preferredUsername,
      });

      return Response.json({
        access_token: accessToken,
        id_token: idToken,
        token_type: "Bearer",
        expires_in: 3600,
        scope: "openid profile email",
      });
    },

    async userInfo(req: Request) {
      const authHeader = req.headers.get("authorization");
      const accessToken = authHeader?.startsWith("Bearer ")
        ? authHeader.slice("Bearer ".length)
        : null;

      if (!accessToken) {
        return Response.json({ error: "missing_token" }, { status: 401 });
      }

      const profile = accessTokens.get(accessToken);

      if (!profile) {
        return Response.json({ error: "invalid_token" }, { status: 401 });
      }

      return Response.json({
        sub: profile.sub,
        email: profile.email,
        name: profile.name,
        preferred_username: profile.preferredUsername,
      });
    },

    async certs() {
      return Response.json(await exportJwks());
    },

    async discovery(req: Request) {
      const issuer = buildIssuer(new URL(req.url).origin, config);

      return Response.json({
        issuer,
        authorization_endpoint: `${issuer}/protocol/openid-connect/auth`,
        token_endpoint: `${issuer}/protocol/openid-connect/token`,
        userinfo_endpoint: `${issuer}/protocol/openid-connect/userinfo`,
        jwks_uri: `${issuer}/protocol/openid-connect/certs`,
        response_types_supported: ["code"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"],
        token_endpoint_auth_methods_supported: [
          "client_secret_post",
          "none",
        ],
        scopes_supported: ["openid", "profile", "email"],
      });
    },
  };
}
