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

function getCookie(req: Request, name: string) {
  const header = req.headers.get("cookie");

  if (!header) {
    return null;
  }

  const cookies = header.split(";").map((part) => part.trim());
  const match = cookies.find((part) => part.startsWith(`${name}=`));

  return match ? decodeURIComponent(match.slice(name.length + 1)) : null;
}

function createCookie(
  name: string,
  value: string,
  options: {
    maxAge?: number;
    path?: string;
    httpOnly?: boolean;
    sameSite?: "Lax" | "Strict" | "None";
  } = {}
) {
  const parts = [`${name}=${encodeURIComponent(value)}`];

  parts.push(`Path=${options.path ?? "/"}`);
  parts.push(`SameSite=${options.sameSite ?? "Lax"}`);

  if (options.maxAge !== undefined) {
    parts.push(`Max-Age=${options.maxAge}`);
  }

  if (options.httpOnly !== false) {
    parts.push("HttpOnly");
  }

  return parts.join("; ");
}

function clearCookie(name: string, path = "/") {
  return createCookie(name, "", { maxAge: 0, path });
}

function escapeHtml(value: string) {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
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
  const basePath = (config.issuerPath ?? "").trim();

  if (!basePath || basePath === "/") {
    return "";
  }

  return `/${basePath.replace(/^\/+|\/+$/g, "")}`;
}

function getIssuerUiBasePath(config: MiniKeycloakConfig) {
  return getIssuerBasePath(config) || "";
}

function getRealmLoginPath(config: MiniKeycloakConfig, realmName: string) {
  return `${getIssuerUiBasePath(config)}/realms/${realmName}/login`;
}

function getRealmLoginActionPath(config: MiniKeycloakConfig, realmName: string) {
  return `${getIssuerBasePath(config)}/realms/${realmName}/login`;
}

function getRealmSessionCookieName(realmName: string) {
  return `mini-keycloak.session.${realmName}`;
}

function getRealmTransactionCookieName(realmName: string) {
  return `mini-keycloak.tx.${realmName}`;
}

function buildIssuer(
  origin: string,
  config: MiniKeycloakConfig,
  realmName: string
) {
  const basePath = getIssuerBasePath(config);
  return `${origin}${basePath}/realms/${realmName}`;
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

type AuthorizationTransaction = {
  clientId: string;
  redirectUri: string;
  state: string | null;
  scope: string;
  nonce: string | null;
  codeChallenge: string | null;
  codeChallengeMethod: string | null;
  prompt: string | null;
};

function encodeTransaction(transaction: AuthorizationTransaction) {
  return btoa(JSON.stringify(transaction));
}

function decodeTransaction(value: string | null) {
  if (!value) {
    return null;
  }

  try {
    return JSON.parse(atob(value)) as AuthorizationTransaction;
  } catch {
    return null;
  }
}

function createAuthorizeCode(params: {
  store: Awaited<ReturnType<ReturnType<typeof createMiniKeycloakStore>["read"]>>;
  realmName: string;
  clientId: string;
  redirectUri: string;
  userSub: string;
  scope: string;
  nonce?: string;
  codeChallenge?: string;
  codeChallengeMethod?: string;
}) {
  const code = randomValue("code");
  const authTime = Math.floor(Date.now() / 1000);
  const sessionState = randomValue("sid");

  params.store.authorizationCodes[code] = {
    clientId: params.clientId,
    redirectUri: params.redirectUri,
    scope: params.scope,
    realmName: params.realmName,
    userSub: params.userSub,
    expiresAt: Math.floor(Date.now() / 1000) + 600,
    authTime,
    sessionState,
    nonce: params.nonce,
    codeChallenge: params.codeChallenge,
    codeChallengeMethod: params.codeChallengeMethod,
  } satisfies AuthorizationRecord;

  return code;
}

export function createMiniKeycloak(config: MiniKeycloakConfig = {}) {
  const defaultClientId = config.clientId ?? "mini-auth-demo-client";
  const storeAccess = createMiniKeycloakStore(config);
  const rotateRefreshToken = config.rotateRefreshToken ?? true;

  return {
    async loginPage(req: Request) {
      const url = new URL(req.url);
      const store = await storeAccess.read();
      const realm = getRealmForRequest(req, config, store.realms);

      if (!realm) {
        return new Response("Invalid realm", { status: 400 });
      }

      const data = await this.getLoginPageData(realm.name);

      if (!data) {
        return new Response("Realm not found", { status: 404 });
      }

      const error = url.searchParams.get("error");
      const userCards = data.users
        .map(
          (user) => `
            <div class="card">
              <div class="title">${escapeHtml(user.name)}</div>
              <div class="muted">${escapeHtml(user.preferredUsername)} · ${escapeHtml(user.email)}</div>
              <div class="tiny">demo password: <code>123456</code></div>
            </div>
          `
        )
        .join("");
      const clientCards = data.clients
        .map(
          (client) => `
            <div class="card">
              <div class="title">${escapeHtml(client.clientId)}</div>
              <div class="muted">${client.public ? "Public" : "Confidential"} · ${escapeHtml(client.tokenEndpointAuthMethod)}</div>
            </div>
          `
        )
        .join("");

      const html = `<!doctype html>
        <html lang="en">
          <head>
            <meta charset="utf-8" />
            <meta name="viewport" content="width=device-width, initial-scale=1" />
            <title>mini-keycloak · ${escapeHtml(data.realm)}</title>
            <style>
              body { margin: 0; font-family: ui-sans-serif, system-ui, sans-serif; background: #f4f4f5; color: #18181b; }
              main { max-width: 1100px; margin: 0 auto; padding: 40px 24px; }
              .grid { display: grid; gap: 24px; grid-template-columns: 1.2fr 0.8fr; }
              .panel { background: white; border: 1px solid #e4e4e7; border-radius: 28px; padding: 32px; box-shadow: 0 8px 30px rgba(0,0,0,0.04); }
              .eyebrow { text-transform: uppercase; letter-spacing: 0.2em; font-size: 12px; color: #71717a; }
              h1 { font-size: 40px; margin: 12px 0; }
              p { color: #52525b; line-height: 1.6; }
              label { display: block; margin-bottom: 16px; font-size: 14px; color: #3f3f46; }
              input { width: 100%; box-sizing: border-box; margin-top: 8px; padding: 14px 16px; border-radius: 18px; border: 1px solid #d4d4d8; font-size: 14px; }
              button { border: 0; border-radius: 999px; background: #18181b; color: white; padding: 14px 20px; font-size: 14px; cursor: pointer; }
              .stack { display: grid; gap: 14px; }
              .card { border: 1px solid #e4e4e7; background: #fafafa; border-radius: 20px; padding: 16px; }
              .title { font-weight: 600; color: #18181b; }
              .muted { font-size: 14px; color: #52525b; margin-top: 4px; }
              .tiny { font-size: 12px; color: #71717a; margin-top: 8px; }
              .error { border: 1px solid #fecaca; background: #fef2f2; color: #b91c1c; border-radius: 18px; padding: 12px 14px; margin-bottom: 16px; font-size: 14px; }
              a { color: #3f3f46; }
              @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } h1 { font-size: 32px; } }
            </style>
          </head>
          <body>
            <main>
              <div class="grid">
                <section class="panel">
                  <div class="eyebrow">mini-keycloak realm</div>
                  <h1>Sign in to ${escapeHtml(data.realm)}</h1>
                  <p>This is the issuer-side login page. Your app redirects here, the identity provider authenticates the user, and then sends an authorization code back to the client application.</p>
                  <form method="post" action="${escapeHtml(getRealmLoginActionPath(config, data.realm))}">
                    ${error ? `<div class="error">${escapeHtml(error)}</div>` : ""}
                    <label>Username or email
                      <input name="username" value="${escapeHtml(data.users[0]?.preferredUsername ?? "")}" />
                    </label>
                    <label>Password
                      <input name="password" type="password" value="123456" />
                    </label>
                    <button type="submit">Continue</button>
                  </form>
                </section>
                <aside class="stack">
                  <section class="panel">
                    <div class="title" style="margin-bottom: 14px;">Demo users</div>
                    <div class="stack">${userCards}</div>
                  </section>
                  <section class="panel">
                    <div class="title" style="margin-bottom: 14px;">Registered clients</div>
                    <div class="stack">${clientCards}</div>
                    <p class="tiny"><a href="${escapeHtml(`${getIssuerUiBasePath(config)}/admin` || "/admin")}">Open admin overview</a></p>
                  </section>
                </aside>
              </div>
            </main>
          </body>
        </html>`;

      return new Response(html, {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
        },
      });
    },

    async adminPage() {
      const snapshot = await this.getAdminSnapshot();
      const realmBlocks = snapshot.realms
        .map(
          (realm) => `
            <section class="panel">
              <div style="display:flex;justify-content:space-between;gap:16px;align-items:start;flex-wrap:wrap;">
                <div>
                  <div class="title" style="font-size:28px;">Realm: ${escapeHtml(realm.name)}</div>
                  <div class="muted">${realm.userCount} users · ${realm.clientCount} clients</div>
                </div>
                <a class="pill" href="${escapeHtml(`${getIssuerUiBasePath(config)}/realms/${realm.name}/login` || `/realms/${realm.name}/login`)}">Open login</a>
              </div>
              <div class="split">
                <div>
                  <div class="eyebrow">Users</div>
                  <div class="stack">
                    ${realm.users
                      .map(
                        (user) => `
                          <div class="card">
                            <div class="title">${escapeHtml(user.name)}</div>
                            <div class="muted">${escapeHtml(user.preferredUsername)} · ${escapeHtml(user.email)}</div>
                            <div class="tiny">sub: ${escapeHtml(user.sub)}</div>
                          </div>
                        `
                      )
                      .join("")}
                  </div>
                </div>
                <div>
                  <div class="eyebrow">Clients</div>
                  <div class="stack">
                    ${realm.clients
                      .map(
                        (client) => `
                          <div class="card">
                            <div class="title">${escapeHtml(client.clientId)}</div>
                            <div class="muted">${client.public ? "Public" : "Confidential"} · ${escapeHtml(client.tokenEndpointAuthMethod)}</div>
                            <div class="tiny">Redirects: ${escapeHtml(client.redirectUris.join(", "))}</div>
                          </div>
                        `
                      )
                      .join("")}
                  </div>
                </div>
              </div>
            </section>
          `
        )
        .join("");

      const html = `<!doctype html>
        <html lang="en">
          <head>
            <meta charset="utf-8" />
            <meta name="viewport" content="width=device-width, initial-scale=1" />
            <title>mini-keycloak admin</title>
            <style>
              body { margin: 0; font-family: ui-sans-serif, system-ui, sans-serif; background: #f4f4f5; color: #18181b; }
              main { max-width: 1100px; margin: 0 auto; padding: 40px 24px; display:grid; gap:24px; }
              .panel { background: white; border: 1px solid #e4e4e7; border-radius: 28px; padding: 28px; box-shadow: 0 8px 30px rgba(0,0,0,0.04); }
              .eyebrow { text-transform: uppercase; letter-spacing: 0.2em; font-size: 12px; color: #71717a; margin-bottom: 14px; }
              .stats { display:grid; gap:16px; grid-template-columns: repeat(3, 1fr); }
              .card { border: 1px solid #e4e4e7; background: #fafafa; border-radius: 20px; padding: 16px; }
              .title { font-weight: 600; color: #18181b; }
              .muted { font-size: 14px; color: #52525b; margin-top: 4px; }
              .tiny { font-size: 12px; color: #71717a; margin-top: 8px; }
              .split { display:grid; gap:24px; grid-template-columns: repeat(2, 1fr); margin-top:24px; }
              .stack { display:grid; gap:14px; margin-top:12px; }
              .pill { border: 1px solid #d4d4d8; border-radius: 999px; padding: 10px 16px; color: #27272a; text-decoration:none; }
              h1 { font-size: 40px; margin: 8px 0; }
              p { color: #52525b; line-height: 1.6; }
              @media (max-width: 900px) { .stats, .split { grid-template-columns: 1fr; } h1 { font-size: 32px; } }
            </style>
          </head>
          <body>
            <main>
              <section class="panel">
                <div class="eyebrow">mini-keycloak admin</div>
                <h1>Issuer overview</h1>
                <p>This page shows realms, clients, users, and live token state from the standalone mini-keycloak service.</p>
              </section>
              <section class="stats">
                <div class="panel"><div class="muted">Authorization codes</div><div class="title" style="font-size:36px;margin-top:8px;">${snapshot.tokenCounts.authorizationCodes}</div></div>
                <div class="panel"><div class="muted">Access tokens</div><div class="title" style="font-size:36px;margin-top:8px;">${snapshot.tokenCounts.accessTokens}</div></div>
                <div class="panel"><div class="muted">Refresh tokens</div><div class="title" style="font-size:36px;margin-top:8px;">${snapshot.tokenCounts.refreshTokens}</div></div>
              </section>
              ${realmBlocks}
            </main>
          </body>
        </html>`;

      return new Response(html, {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
        },
      });
    },

    async getLoginPageData(realmName?: string) {
      const store = await storeAccess.read();
      const realm =
        store.realms.find((entry) => entry.name === realmName) ??
        store.realms[0] ??
        null;

      if (!realm) {
        return null;
      }

      return {
        realm: realm.name,
        users: (realm.users ?? []).map((user) => ({
          sub: user.sub,
          email: user.email,
          name: user.name,
          preferredUsername: user.preferredUsername,
        })),
        clients: realm.clients.map((client) => ({
          clientId: client.clientId,
          public: client.public ?? false,
          tokenEndpointAuthMethod: getClientAuthMethod(client),
        })),
      };
    },

    async getAdminSnapshot() {
      const store = await storeAccess.read();

      return {
        realms: store.realms.map((realm) => ({
          name: realm.name,
          userCount: realm.users?.length ?? 0,
          clientCount: realm.clients.length,
          users: (realm.users ?? []).map((user) => ({
            sub: user.sub,
            email: user.email,
            name: user.name,
            preferredUsername: user.preferredUsername,
          })),
          clients: realm.clients.map((client) => ({
            clientId: client.clientId,
            public: client.public ?? false,
            tokenEndpointAuthMethod: getClientAuthMethod(client),
            redirectUris: client.redirectUris ?? [],
            postLogoutRedirectUris: client.postLogoutRedirectUris ?? [],
          })),
        })),
        tokenCounts: {
          authorizationCodes: Object.keys(store.authorizationCodes).length,
          accessTokens: Object.keys(store.accessTokens).length,
          refreshTokens: Object.keys(store.refreshTokens).length,
        },
      };
    },

    async login(req: Request) {
      const url = new URL(req.url);
      const store = await storeAccess.read();
      const realm = getRealmForRequest(req, config, store.realms);

      if (!realm) {
        return new Response("Invalid realm", { status: 400 });
      }

      const form = new URLSearchParams(await req.text());
      const username = form.get("username");
      const password = form.get("password");
      const transactionCookieName = getRealmTransactionCookieName(realm.name);
      const transaction = decodeTransaction(getCookie(req, transactionCookieName));

      if (!transaction) {
        return Response.redirect(
          new URL(getRealmLoginPath(config, realm.name), url.origin)
        );
      }

      const user =
        (realm.users ?? []).find(
          (entry) =>
            entry.preferredUsername === username ||
            entry.email === username ||
            entry.sub === username
        ) ?? null;

      if (!user || (user.password && user.password !== password)) {
        const redirectUrl = new URL(getRealmLoginPath(config, realm.name), url.origin);
        redirectUrl.searchParams.set("error", "Invalid username or password");
        return Response.redirect(redirectUrl);
      }

      const code = createAuthorizeCode({
        store,
        clientId: transaction.clientId,
        realmName: realm.name,
        redirectUri: transaction.redirectUri,
        userSub: user.sub,
        scope: transaction.scope,
        nonce: transaction.nonce ?? undefined,
        codeChallenge: transaction.codeChallenge ?? undefined,
        codeChallengeMethod: transaction.codeChallengeMethod ?? undefined,
      });
      await storeAccess.write(store);

      const callbackUrl = new URL(transaction.redirectUri);
      callbackUrl.searchParams.set("code", code);

      if (transaction.state) {
        callbackUrl.searchParams.set("state", transaction.state);
      }

      const response = Response.redirect(callbackUrl);
      response.headers.append(
        "Set-Cookie",
        createCookie(getRealmSessionCookieName(realm.name), user.sub, {
          maxAge: 60 * 60 * 8,
          path: `${getIssuerBasePath(config).replace(/\/$/, "")}/realms/${realm.name}`,
        })
      );
      response.headers.append(
        "Set-Cookie",
        clearCookie(
          transactionCookieName,
          `${getIssuerBasePath(config).replace(/\/$/, "")}/realms/${realm.name}`
        )
      );
      return response;
    },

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

      const sessionCookieName = getRealmSessionCookieName(realm.name);
      const sessionUserSub = getCookie(req, sessionCookieName);
      const user = sessionUserSub
        ? getUserFromRealm(realm, sessionUserSub)
        : null;

      if (!user) {
        if (prompt === "none") {
          const errorUrl = new URL(redirectUri);
          errorUrl.searchParams.set("error", "login_required");

          if (state) {
            errorUrl.searchParams.set("state", state);
          }

          return Response.redirect(errorUrl);
        }

        const loginUrl = new URL(
          getRealmLoginPath(config, realm.name),
          new URL(req.url).origin
        );
        const transactionCookieName = getRealmTransactionCookieName(realm.name);
        const transaction = encodeTransaction({
          clientId: client.clientId,
          redirectUri,
          state,
          scope,
          nonce: url.searchParams.get("nonce"),
          codeChallenge: url.searchParams.get("code_challenge"),
          codeChallengeMethod: url.searchParams.get("code_challenge_method"),
          prompt,
        });
        const response = Response.redirect(loginUrl);
        response.headers.append(
          "Set-Cookie",
          createCookie(transactionCookieName, transaction, {
            maxAge: 600,
            path: `${getIssuerBasePath(config).replace(/\/$/, "")}/realms/${realm.name}`,
          })
        );
        return response;
      }

      const code = createAuthorizeCode({
        store,
        clientId: client.clientId,
        realmName: realm.name,
        redirectUri,
        userSub: user.sub,
        scope,
        nonce: url.searchParams.get("nonce") ?? undefined,
        codeChallenge: url.searchParams.get("code_challenge") ?? undefined,
        codeChallengeMethod:
          url.searchParams.get("code_challenge_method") ?? undefined,
      });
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

      const sessionCookie = clearCookie(
        getRealmSessionCookieName(realm.name),
        `${getIssuerBasePath(config).replace(/\/$/, "")}/realms/${realm.name}`
      );

      if (!postLogoutRedirectUri) {
        return new Response("Logged out", {
          headers: {
            "Set-Cookie": sessionCookie,
          },
        });
      }

      const redirectUrl = new URL(postLogoutRedirectUri);

      if (state) {
        redirectUrl.searchParams.set("state", state);
      }

      const response = Response.redirect(redirectUrl);
      response.headers.append("Set-Cookie", sessionCookie);
      return response;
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
