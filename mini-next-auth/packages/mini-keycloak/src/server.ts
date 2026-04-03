import {
  MiniKeycloakClient,
  MiniKeycloakConfig,
  MiniKeycloakRealm,
  MiniKeycloakUser,
} from "./types.js";
import {
  AuthorizationRecord,
  createMiniKeycloakStore,
  RefreshTokenRecord,
  TokenRecord,
} from "./store.js";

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

function decodeBase64UrlJson<T extends Record<string, unknown>>(value: string) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padding = "=".repeat((4 - (normalized.length % 4)) % 4);
  return JSON.parse(atob(normalized + padding)) as T;
}

function parseJwtPayload(idToken: string) {
  const payload = idToken.split(".")[1];

  if (!payload) {
    return null;
  }

  try {
    return decodeBase64UrlJson<Record<string, unknown>>(payload);
  } catch {
    return null;
  }
}

function parseBasicAuth(req: Request) {
  const header = req.headers.get("authorization");

  if (!header?.startsWith("Basic ")) {
    return null;
  }

  try {
    const decoded = atob(header.slice("Basic ".length));
    const separatorIndex = decoded.indexOf(":");

    if (separatorIndex < 0) {
      return null;
    }

    return {
      clientId: decoded.slice(0, separatorIndex),
      clientSecret: decoded.slice(separatorIndex + 1),
    };
  } catch {
    return null;
  }
}

function resolveClientCredentials(
  req: Request,
  params: URLSearchParams,
  defaultClientId: string
) {
  const basic = parseBasicAuth(req);

  return {
    clientId: basic?.clientId ?? params.get("client_id") ?? defaultClientId,
    clientSecret: basic?.clientSecret ?? params.get("client_secret"),
    usedBasicAuth: Boolean(basic),
  };
}

function getClientAuthMethod(client: MiniKeycloakClient) {
  if (client.tokenEndpointAuthMethod) {
    return client.tokenEndpointAuthMethod;
  }

  if (client.public || !client.clientSecret) {
    return "none";
  }

  return "client_secret_post";
}

function isClientAuthenticationValid(
  client: MiniKeycloakClient,
  clientSecret: string | null,
  usedBasicAuth: boolean
) {
  const method = getClientAuthMethod(client);

  if (method === "none") {
    return client.public !== false && !clientSecret && !usedBasicAuth;
  }

  if (!client.clientSecret || clientSecret !== client.clientSecret) {
    return false;
  }

  if (method === "client_secret_basic") {
    return usedBasicAuth;
  }

  if (method === "client_secret_post") {
    return !usedBasicAuth;
  }

  return false;
}

function getRealmSupportedAuthMethods(realm: MiniKeycloakRealm) {
  return Array.from(
    new Set(realm.clients.map((client) => getClientAuthMethod(client)))
  );
}

function revokeTokensForSessionState(
  store: Awaited<ReturnType<ReturnType<typeof createMiniKeycloakStore>["read"]>>,
  sessionState: string
) {
  for (const [token, record] of Object.entries(store.accessTokens)) {
    if (record.sessionState === sessionState) {
      delete store.accessTokens[token];
    }
  }

  for (const [token, record] of Object.entries(store.refreshTokens)) {
    if (record.sessionState === sessionState) {
      delete store.refreshTokens[token];
    }
  }
}

async function issueTokenSet(params: {
  store: Awaited<ReturnType<ReturnType<typeof createMiniKeycloakStore>["read"]>>;
  clientId: string;
  realmName: string;
  scope: string;
  issuer: string;
  user: MiniKeycloakUser;
  authTime: number;
  sessionState: string;
  nonce?: string;
  existingRefreshToken?: string;
}) {
  const accessToken = randomValue("access");
  const expiresIn = 300;
  const expiresAt = Math.floor(Date.now() / 1000) + expiresIn;
  params.store.accessTokens[accessToken] = {
    userSub: params.user.sub,
    realmName: params.realmName,
    clientId: params.clientId,
    scope: params.scope,
    expiresAt,
    sessionState: params.sessionState,
  } satisfies TokenRecord;

  const wantsOfflineAccess = params.scope.split(/\s+/).includes("offline_access");
  const refreshToken =
    params.existingRefreshToken ??
    (wantsOfflineAccess ? randomValue("refresh") : undefined);

  if (refreshToken) {
    params.store.refreshTokens[refreshToken] = {
      userSub: params.user.sub,
      realmName: params.realmName,
      clientId: params.clientId,
      authTime: params.authTime,
      sessionState: params.sessionState,
      nonce: params.nonce,
      scope: params.scope,
    } satisfies RefreshTokenRecord;
  }

  const now = Math.floor(Date.now() / 1000);
  const idToken = await signJwt({
    iss: params.issuer,
    aud: params.clientId,
    exp: expiresAt,
    iat: now,
    auth_time: params.authTime,
    sid: params.sessionState,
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
    expires_in: expiresIn,
    scope: params.scope,
    session_state: params.sessionState,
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

function getIssuerBasePath(config: MiniKeycloakConfig) {
  return config.issuerPath ?? "/api/mock-oidc";
}

function buildIssuer(
  origin: string,
  config: MiniKeycloakConfig,
  realmName: string
) {
  const basePath = getIssuerBasePath(config);
  const normalizedPath = basePath.startsWith("/") ? basePath : `/${basePath}`;
  return `${origin}${normalizedPath}/realms/${realmName}`;
}

function getClient(
  realm: MiniKeycloakRealm,
  clientId: string | null
): MiniKeycloakClient | null {
  if (!clientId) {
    return null;
  }

  return realm.clients.find((client) => client.clientId === clientId) ?? null;
}

function getRealmForRequest(
  req: Request,
  config: MiniKeycloakConfig,
  realms: MiniKeycloakRealm[]
) {
  const pathname = new URL(req.url).pathname;
  const basePath = getIssuerBasePath(config).replace(/\/$/, "");
  const match = pathname.match(new RegExp(`${basePath}/realms/([^/]+)`));
  const realmName = match?.[1] ?? config.realm ?? realms[0]?.name;

  return realms.find((realm) => realm.name === realmName) ?? null;
}

function getUserFromRealm(realm: MiniKeycloakRealm, userSub?: string | null) {
  const users = realm.users ?? [];

  if (userSub) {
    return users.find((user) => user.sub === userSub) ?? null;
  }

  return users[0] ?? null;
}

function matchesAllowedUri(uri: string, allowedUris?: string[]) {
  if (!allowedUris?.length) {
    return true;
  }

  return allowedUris.includes(uri);
}

export function createMiniKeycloak(config: MiniKeycloakConfig = {}) {
  const defaultClientId = config.clientId ?? "mini-auth-demo-client";
  const storeAccess = createMiniKeycloakStore(config);
  const rotateRefreshToken = config.rotateRefreshToken ?? true;

  return {
    async authorize(req: Request) {
      const url = new URL(req.url);
      const store = await storeAccess.read();
      const realm = getRealmForRequest(req, config, store.realms);

      if (!realm) {
        return new Response("Invalid realm", { status: 400 });
      }

      const client = getClient(realm, url.searchParams.get("client_id"));
      const redirectUri = url.searchParams.get("redirect_uri");
      const state = url.searchParams.get("state");
      const scope = url.searchParams.get("scope") ?? "openid profile email";
      const prompt = url.searchParams.get("prompt");
      const responseType = url.searchParams.get("response_type");

      if (!client) {
        return new Response("Invalid client_id", { status: 400 });
      }

      if (responseType !== "code") {
        return new Response("Unsupported response_type", { status: 400 });
      }

      if (!redirectUri) {
        return new Response("Missing redirect_uri", { status: 400 });
      }

      if (!matchesAllowedUri(redirectUri, client.redirectUris)) {
        return new Response("Invalid redirect_uri", { status: 400 });
      }

      if (!scope.split(/\s+/).includes("openid")) {
        return new Response("Invalid scope", { status: 400 });
      }

      if (prompt && prompt !== "none") {
        return new Response("Unsupported prompt", { status: 400 });
      }

      const user = getUserFromRealm(realm);

      if (!user) {
        if (prompt === "none") {
          const errorUrl = new URL(redirectUri);
          errorUrl.searchParams.set("error", "login_required");

          if (state) {
            errorUrl.searchParams.set("state", state);
          }

          return Response.redirect(errorUrl);
        }

        return new Response("No users configured for realm", { status: 400 });
      }

      const code = randomValue("code");
      const authTime = Math.floor(Date.now() / 1000);
      const sessionState = randomValue("sid");
      store.authorizationCodes[code] = {
        clientId: client.clientId,
        redirectUri,
        scope,
        realmName: realm.name,
        userSub: user.sub,
        expiresAt: Math.floor(Date.now() / 1000) + 600,
        authTime,
        sessionState,
        nonce: url.searchParams.get("nonce") ?? undefined,
        codeChallenge: url.searchParams.get("code_challenge") ?? undefined,
        codeChallengeMethod:
          url.searchParams.get("code_challenge_method") ?? undefined,
      } satisfies AuthorizationRecord;
      await storeAccess.write(store);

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
      const store = await storeAccess.read();
      const realm = getRealmForRequest(req, config, store.realms);

      if (!realm) {
        return Response.json({ error: "invalid_realm" }, { status: 400 });
      }

      const issuer = buildIssuer(new URL(req.url).origin, config, realm.name);
      const credentials = resolveClientCredentials(req, params, defaultClientId);
      const client = getClient(realm, credentials.clientId);

      if (!client) {
        return Response.json({ error: "invalid_client" }, { status: 400 });
      }

      if (
        !isClientAuthenticationValid(
          client,
          credentials.clientSecret,
          credentials.usedBasicAuth
        )
      ) {
        return Response.json({ error: "invalid_client" }, { status: 400 });
      }

      if (grantType === "refresh_token") {
        const refreshToken = params.get("refresh_token");

        if (!refreshToken) {
          return Response.json({ error: "invalid_request" }, { status: 400 });
        }

        const record = store.refreshTokens[refreshToken];
        if (!record) {
          return Response.json({ error: "invalid_grant" }, { status: 400 });
        }

        if (record.clientId !== credentials.clientId) {
          return Response.json({ error: "invalid_client" }, { status: 400 });
        }

        const nextRefreshToken = rotateRefreshToken
          ? randomValue("refresh")
          : refreshToken;

        if (rotateRefreshToken) {
          delete store.refreshTokens[refreshToken];
        }

        const user = getUserFromRealm(realm, record.userSub);

        if (!user) {
          return Response.json({ error: "invalid_grant" }, { status: 400 });
        }

        const payload = await issueTokenSet({
          store,
          clientId: record.clientId,
          realmName: realm.name,
          scope: record.scope,
          issuer,
          user,
          authTime: record.authTime,
          sessionState: record.sessionState,
          nonce: record.nonce,
          existingRefreshToken: nextRefreshToken,
        });
        await storeAccess.write(store);

        return Response.json(payload);
      }

      const code = params.get("code");

      if (grantType !== "authorization_code" || !code) {
        return Response.json({ error: "invalid_request" }, { status: 400 });
      }

      const record = store.authorizationCodes[code];
      if (!record) {
        return Response.json({ error: "invalid_grant" }, { status: 400 });
      }

      if (record.expiresAt <= Math.floor(Date.now() / 1000)) {
        delete store.authorizationCodes[code];
        await storeAccess.write(store);
        return Response.json({ error: "invalid_grant" }, { status: 400 });
      }

      if (record.clientId !== credentials.clientId) {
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

      const user = getUserFromRealm(realm, record.userSub);

      if (!user) {
        return Response.json({ error: "invalid_grant" }, { status: 400 });
      }

      delete store.authorizationCodes[code];

      const payload = await issueTokenSet({
        store,
        clientId: credentials.clientId,
        realmName: realm.name,
        scope: record.scope,
        issuer,
        user,
        authTime: record.authTime,
        sessionState: record.sessionState,
        nonce: record.nonce,
      });
      await storeAccess.write(store);

      return Response.json(payload);
    },

    async userInfo(req: Request) {
      const authHeader = req.headers.get("authorization");
      const accessToken = authHeader?.startsWith("Bearer ")
        ? authHeader.slice("Bearer ".length)
        : null;

      if (!accessToken) {
        return Response.json({ error: "missing_token" }, { status: 401 });
      }

      const store = await storeAccess.read();
      const profile = store.accessTokens[accessToken];

      if (!profile || profile.expiresAt <= Math.floor(Date.now() / 1000)) {
        return Response.json({ error: "invalid_token" }, { status: 401 });
      }

      const realm = store.realms.find((entry) => entry.name === profile.realmName);
      const user = realm ? getUserFromRealm(realm, profile.userSub) : null;

      if (!user) {
        return Response.json({ error: "invalid_token" }, { status: 401 });
      }

      return Response.json({
        sub: user.sub,
        email: user.email,
        name: user.name,
        preferred_username: user.preferredUsername,
        sid: profile.sessionState,
      });
    },

    async certs() {
      return Response.json(await exportJwks());
    },

    async discovery(req: Request) {
      const store = await storeAccess.read();
      const realm = getRealmForRequest(req, config, store.realms);

      if (!realm) {
        return Response.json({ error: "invalid_realm" }, { status: 400 });
      }

      const issuer = buildIssuer(new URL(req.url).origin, config, realm.name);

      return Response.json({
        issuer,
        authorization_endpoint: `${issuer}/protocol/openid-connect/auth`,
        token_endpoint: `${issuer}/protocol/openid-connect/token`,
        userinfo_endpoint: `${issuer}/protocol/openid-connect/userinfo`,
        jwks_uri: `${issuer}/protocol/openid-connect/certs`,
        end_session_endpoint: `${issuer}/protocol/openid-connect/logout`,
        revocation_endpoint: `${issuer}/protocol/openid-connect/revoke`,
        introspection_endpoint: `${issuer}/protocol/openid-connect/introspect`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"],
        token_endpoint_auth_methods_supported: getRealmSupportedAuthMethods(
          realm
        ),
        scopes_supported: ["openid", "profile", "email", "offline_access"],
        claims_supported: [
          "sub",
          "email",
          "name",
          "preferred_username",
          "sid",
          "auth_time",
        ],
        prompt_values_supported: ["none"],
      });
    },

    async logout(req: Request) {
      const url = new URL(req.url);
      const store = await storeAccess.read();
      const realm = getRealmForRequest(req, config, store.realms);

      if (!realm) {
        return new Response("Invalid realm", { status: 400 });
      }

      const client = getClient(realm, url.searchParams.get("client_id"));
      const postLogoutRedirectUri = url.searchParams.get(
        "post_logout_redirect_uri"
      );
      const state = url.searchParams.get("state");
      const idTokenHint = url.searchParams.get("id_token_hint");
      const idTokenPayload = idTokenHint ? parseJwtPayload(idTokenHint) : null;
      const hintedSessionState =
        typeof idTokenPayload?.sid === "string" ? idTokenPayload.sid : null;
      const hintedClientId =
        typeof idTokenPayload?.aud === "string" ? idTokenPayload.aud : null;
      const resolvedClient = client ?? getClient(realm, hintedClientId);

      if (!resolvedClient) {
        return new Response("Invalid client_id", { status: 400 });
      }

      if (
        postLogoutRedirectUri &&
        !matchesAllowedUri(
          postLogoutRedirectUri,
          resolvedClient.postLogoutRedirectUris
        )
      ) {
        return new Response("Invalid post_logout_redirect_uri", { status: 400 });
      }

      if (hintedSessionState) {
        revokeTokensForSessionState(store, hintedSessionState);
        await storeAccess.write(store);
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

    async revoke(req: Request) {
      const store = await storeAccess.read();
      const realm = getRealmForRequest(req, config, store.realms);

      if (!realm) {
        return Response.json({ error: "invalid_realm" }, { status: 400 });
      }

      const params = new URLSearchParams(await req.text());
      const credentials = resolveClientCredentials(req, params, defaultClientId);
      const client = getClient(realm, credentials.clientId);

      if (!client) {
        return Response.json({ error: "invalid_client" }, { status: 400 });
      }

      if (
        !isClientAuthenticationValid(
          client,
          credentials.clientSecret,
          credentials.usedBasicAuth
        )
      ) {
        return Response.json({ error: "invalid_client" }, { status: 400 });
      }

      const token = params.get("token");

      if (token) {
        delete store.accessTokens[token];
        delete store.refreshTokens[token];
        await storeAccess.write(store);
      }

      return new Response(null, { status: 200 });
    },

    async introspect(req: Request) {
      const store = await storeAccess.read();
      const realm = getRealmForRequest(req, config, store.realms);

      if (!realm) {
        return Response.json({ error: "invalid_realm" }, { status: 400 });
      }

      const params = new URLSearchParams(await req.text());
      const credentials = resolveClientCredentials(req, params, defaultClientId);
      const client = getClient(realm, credentials.clientId);

      if (!client) {
        return Response.json({ error: "invalid_client" }, { status: 400 });
      }

      if (
        !isClientAuthenticationValid(
          client,
          credentials.clientSecret,
          credentials.usedBasicAuth
        )
      ) {
        return Response.json({ error: "invalid_client" }, { status: 400 });
      }

      const token = params.get("token");

      if (!token) {
        return Response.json({ active: false });
      }

      const accessRecord = store.accessTokens[token];

      if (accessRecord) {
        const active = accessRecord.expiresAt > Math.floor(Date.now() / 1000);

        return Response.json({
          active,
          client_id: accessRecord.clientId,
          scope: accessRecord.scope,
          sub: accessRecord.userSub,
          exp: accessRecord.expiresAt,
          sid: accessRecord.sessionState,
          token_type: "Bearer",
        });
      }

      const refreshRecord = store.refreshTokens[token];

      if (refreshRecord) {
        return Response.json({
          active: true,
          client_id: refreshRecord.clientId,
          scope: refreshRecord.scope,
          sub: refreshRecord.userSub,
          sid: refreshRecord.sessionState,
          auth_time: refreshRecord.authTime,
          token_type: "Refresh",
        });
      }

      return Response.json({ active: false });
    },
  };
}
