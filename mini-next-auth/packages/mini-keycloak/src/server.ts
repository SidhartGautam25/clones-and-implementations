import {
  MiniKeycloakClient,
  MiniKeycloakConfig,
  MiniKeycloakUser,
} from "./types.js";

type AuthorizationRecord = {
  clientId: string;
  redirectUri: string;
  scope: string;
  nonce?: string;
  codeChallenge?: string;
  codeChallengeMethod?: string;
};

type TokenRecord = MiniKeycloakUser;
type RefreshTokenRecord = {
  user: MiniKeycloakUser;
  clientId: string;
  nonce?: string;
  scope: string;
};

const authorizationCodes = new Map<string, AuthorizationRecord>();
const accessTokens = new Map<string, TokenRecord>();
const refreshTokens = new Map<string, RefreshTokenRecord>();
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

async function issueTokenSet(params: {
  clientId: string;
  scope: string;
  issuer: string;
  user: MiniKeycloakUser;
  nonce?: string;
  existingRefreshToken?: string;
}) {
  const accessToken = randomValue("access");
  accessTokens.set(accessToken, params.user);

  const wantsOfflineAccess = params.scope.split(/\s+/).includes("offline_access");
  const refreshToken =
    params.existingRefreshToken ??
    (wantsOfflineAccess ? randomValue("refresh") : undefined);

  if (refreshToken) {
    refreshTokens.set(refreshToken, {
      user: params.user,
      clientId: params.clientId,
      nonce: params.nonce,
      scope: params.scope,
    });
  }

  const now = Math.floor(Date.now() / 1000);
  const idToken = await signJwt({
    iss: params.issuer,
    aud: params.clientId,
    exp: now + 300,
    iat: now,
    nonce: params.nonce,
    sub: params.user.sub,
    email: params.user.email,
    name: params.user.name,
    preferred_username: params.user.preferredUsername,
  });

  return {
    access_token: accessToken,
    refresh_token: refreshToken,
    id_token: idToken,
    token_type: "Bearer",
    expires_in: 300,
    scope: params.scope,
  };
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

function resolveClients(config: MiniKeycloakConfig): MiniKeycloakClient[] {
  if (config.clients?.length) {
    return config.clients;
  }

  return [
    {
      clientId: config.clientId ?? "mini-auth-demo-client",
      public: true,
    },
  ];
}

function getClient(
  clients: MiniKeycloakClient[],
  clientId: string | null
): MiniKeycloakClient | null {
  if (!clientId) {
    return null;
  }

  return clients.find((client) => client.clientId === clientId) ?? null;
}

function matchesAllowedUri(uri: string, allowedUris?: string[]) {
  if (!allowedUris?.length) {
    return true;
  }

  return allowedUris.includes(uri);
}

export function createMiniKeycloak(config: MiniKeycloakConfig = {}) {
  const user = config.defaultUser ?? defaultUser();
  const defaultClientId = config.clientId ?? "mini-auth-demo-client";
  const clients = resolveClients(config);
  const rotateRefreshToken = config.rotateRefreshToken ?? true;

  return {
    async authorize(req: Request) {
      const url = new URL(req.url);
      const client = getClient(clients, url.searchParams.get("client_id"));
      const redirectUri = url.searchParams.get("redirect_uri");
      const state = url.searchParams.get("state");
      const scope = url.searchParams.get("scope") ?? "openid profile email";

      if (!client) {
        return new Response("Invalid client_id", { status: 400 });
      }

      if (!redirectUri) {
        return new Response("Missing redirect_uri", { status: 400 });
      }

      if (!matchesAllowedUri(redirectUri, client.redirectUris)) {
        return new Response("Invalid redirect_uri", { status: 400 });
      }

      const code = randomValue("code");
      authorizationCodes.set(code, {
        clientId: client.clientId,
        redirectUri,
        scope,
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
      const grantType = params.get("grant_type");
      const issuer = buildIssuer(new URL(req.url).origin, config);
      const requestedClientId = params.get("client_id") ?? defaultClientId;
      const client = getClient(clients, requestedClientId);

      if (!client) {
        return Response.json({ error: "invalid_client" }, { status: 400 });
      }

      if (!client.public && client.clientSecret !== params.get("client_secret")) {
        return Response.json({ error: "invalid_client" }, { status: 400 });
      }

      if (grantType === "refresh_token") {
        const refreshToken = params.get("refresh_token");

        if (!refreshToken) {
          return Response.json({ error: "invalid_request" }, { status: 400 });
        }

        const record = refreshTokens.get(refreshToken);
        if (!record) {
          return Response.json({ error: "invalid_grant" }, { status: 400 });
        }

        if (record.clientId !== requestedClientId) {
          return Response.json({ error: "invalid_client" }, { status: 400 });
        }

        const nextRefreshToken = rotateRefreshToken
          ? randomValue("refresh")
          : refreshToken;

        if (rotateRefreshToken) {
          refreshTokens.delete(refreshToken);
        }

        return Response.json(
          await issueTokenSet({
            clientId: record.clientId,
            scope: record.scope,
            issuer,
            user: record.user,
            existingRefreshToken: nextRefreshToken,
          })
        );
      }

      const code = params.get("code");

      if (grantType !== "authorization_code" || !code) {
        return Response.json({ error: "invalid_request" }, { status: 400 });
      }

      const record = authorizationCodes.get(code);
      if (!record) {
        return Response.json({ error: "invalid_grant" }, { status: 400 });
      }

      if (record.clientId !== requestedClientId) {
        return Response.json({ error: "invalid_grant" }, { status: 400 });
      }

      if (params.get("redirect_uri") !== record.redirectUri) {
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

      return Response.json(
        await issueTokenSet({
          clientId: requestedClientId,
          scope: record.scope,
          issuer,
          user,
          nonce: record.nonce,
        })
      );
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
        end_session_endpoint: `${issuer}/protocol/openid-connect/logout`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"],
        token_endpoint_auth_methods_supported: [
          "client_secret_post",
          "none",
        ],
        scopes_supported: ["openid", "profile", "email", "offline_access"],
      });
    },

    async logout(req: Request) {
      const url = new URL(req.url);
      const client = getClient(clients, url.searchParams.get("client_id"));
      const postLogoutRedirectUri = url.searchParams.get(
        "post_logout_redirect_uri"
      );
      const state = url.searchParams.get("state");

      if (!client) {
        return new Response("Invalid client_id", { status: 400 });
      }

      if (
        postLogoutRedirectUri &&
        !matchesAllowedUri(postLogoutRedirectUri, client.postLogoutRedirectUris)
      ) {
        return new Response("Invalid post_logout_redirect_uri", { status: 400 });
      }

      if (!postLogoutRedirectUri) {
        return new Response("Logged out");
      }

      const redirectUrl = new URL(postLogoutRedirectUri);

      if (state) {
        redirectUrl.searchParams.set("state", state);
      }

      return Response.redirect(redirectUrl);
    },
  };
}
