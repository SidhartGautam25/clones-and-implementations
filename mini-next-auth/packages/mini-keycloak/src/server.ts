import {
  MiniKeycloakAuditEvent,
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

function createRedirectResponse(
  location: URL | string,
  headers: HeadersInit = {}
) {
  return new Response(null, {
    status: 302,
    headers: {
      Location: location.toString(),
      ...headers,
    },
  });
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

function isUserEnabled(user: MiniKeycloakUser | null | undefined) {
  return Boolean(user && user.enabled !== false);
}

function isClientEnabled(client: MiniKeycloakClient | null | undefined) {
  return Boolean(client && client.enabled !== false);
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

function revokeSingleToken(
  store: Awaited<ReturnType<ReturnType<typeof createMiniKeycloakStore>["read"]>>,
  token: string
) {
  delete store.accessTokens[token];
  delete store.refreshTokens[token];
}

function appendAuditEvent(
  store: Awaited<ReturnType<ReturnType<typeof createMiniKeycloakStore>["read"]>>,
  event: Omit<MiniKeycloakAuditEvent, "id" | "timestamp">
) {
  store.auditEvents.unshift({
    id: randomValue("event"),
    timestamp: Date.now(),
    ...event,
  });
  store.auditEvents = store.auditEvents.slice(0, 200);
}

function formatDateTime(timestamp: number) {
  return new Date(timestamp).toLocaleString("en-US", {
    dateStyle: "medium",
    timeStyle: "short",
  });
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

function getAdminPath(config: MiniKeycloakConfig) {
  return `${getIssuerUiBasePath(config)}/admin` || "/admin";
}

function getAdminRealmPath(config: MiniKeycloakConfig, realmName: string) {
  return `${getAdminPath(config)}/realms/${encodeURIComponent(realmName)}`;
}

function getAdminUserPath(
  config: MiniKeycloakConfig,
  realmName: string,
  userSub: string
) {
  return `${getAdminRealmPath(config, realmName)}/users/${encodeURIComponent(userSub)}`;
}

function getAdminClientPath(
  config: MiniKeycloakConfig,
  realmName: string,
  clientId: string
) {
  return `${getAdminRealmPath(config, realmName)}/clients/${encodeURIComponent(clientId)}`;
}

function createAdminRedirect(
  config: MiniKeycloakConfig,
  params: {
    status: "success" | "error";
    message: string;
    path?: string;
  }
) {
  const redirectUrl = new URL(`http://local${params.path ?? getAdminPath(config)}`);
  redirectUrl.searchParams.set("status", params.status);
  redirectUrl.searchParams.set("message", params.message);
  return createRedirectResponse(`${redirectUrl.pathname}${redirectUrl.search}`);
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

  return allowedUris.some((allowedUri) => {
    if (allowedUri === uri) {
      return true;
    }

    if (!allowedUri.includes("*")) {
      return false;
    }

    const pattern = allowedUri
      .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
      .replace(/\*/g, ".*");

    return new RegExp(`^${pattern}$`).test(uri);
  });
}

function areScopesAllowed(requestedScope: string, allowedScopes?: string[]) {
  if (!allowedScopes?.length) {
    return true;
  }

  const requested = requestedScope
    .split(/\s+/)
    .map((entry) => entry.trim())
    .filter(Boolean);

  return requested.every((scope) => allowedScopes.includes(scope));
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
              <div class="tiny">PKCE: ${client.requirePkce ? "required" : "optional"} · Nonce: ${client.requireNonce ? "required" : "optional"}</div>
              <div class="tiny">Scopes: ${escapeHtml(client.allowedScopes.join(" "))}</div>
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

    async adminPage(req: Request) {
      const url = new URL(req.url);
      const snapshot = await this.getAdminSnapshot();
      const flashStatus = url.searchParams.get("status");
      const flashMessage = url.searchParams.get("message");
      const realmBlocks = snapshot.realms
        .map(
          (realm) => `
            <section class="panel">
              <div style="display:flex;justify-content:space-between;gap:16px;align-items:start;flex-wrap:wrap;">
                <div>
                  <div class="title" style="font-size:28px;">Realm: ${escapeHtml(realm.name)}</div>
                  <div class="muted">${realm.userCount} users · ${realm.clientCount} clients</div>
                </div>
                <div style="display:flex;gap:12px;flex-wrap:wrap;">
                  <a class="pill" href="${escapeHtml(getAdminRealmPath(config, realm.name))}">Open realm details</a>
                  <a class="pill" href="${escapeHtml(`${getIssuerUiBasePath(config)}/realms/${realm.name}/login` || `/realms/${realm.name}/login`)}">Open login</a>
                  <a class="pill" href="${escapeHtml(`${getAdminPath(config)}/export?realm=${encodeURIComponent(realm.name)}`)}">Download realm export</a>
                  <form method="post" action="${escapeHtml(`${getAdminPath(config)}/export/save`)}">
                    <input type="hidden" name="realm" value="${escapeHtml(realm.name)}" />
                    <button type="submit">Save realm to file</button>
                  </form>
                </div>
              </div>
              <div class="split">
                <div>
                  <div class="eyebrow">Users</div>
                  <div class="stack">
                    ${realm.users
                      .map(
                        (user) => `
                          <div class="card">
                              <div class="title"><a href="${escapeHtml(getAdminUserPath(config, realm.name, user.sub))}">${escapeHtml(user.name)}</a></div>
                              <div class="muted">${escapeHtml(user.preferredUsername)} · ${escapeHtml(user.email)}</div>
                              <div class="tiny">Status: ${user.enabled ? "enabled" : "disabled"}</div>
                              <div class="tiny">sub: ${escapeHtml(user.sub)}</div>
                          </div>
                        `
                      )
                      .join("")}
                    <form method="post" action="${escapeHtml(`${getAdminPath(config)}/users`)}" class="card">
                      <div class="title">Create or update user</div>
                      <input type="hidden" name="realm" value="${escapeHtml(realm.name)}" />
                      <label>Name<input name="name" placeholder="Navneet Demo" /></label>
                      <label>Username<input name="preferredUsername" placeholder="navneet" /></label>
                      <label>Email<input name="email" placeholder="navneet@test.com" /></label>
                      <label>Password<input name="password" type="password" value="123456" /></label>
                      <button type="submit">Save user</button>
                    </form>
                  </div>
                </div>
                <div>
                  <div class="eyebrow">Clients</div>
                  <div class="stack">
                    ${realm.clients
                      .map(
                        (client) => `
                          <div class="card">
                            <div class="title"><a href="${escapeHtml(getAdminClientPath(config, realm.name, client.clientId))}">${escapeHtml(client.clientId)}</a></div>
                            <div class="muted">${client.public ? "Public" : "Confidential"} · ${escapeHtml(client.tokenEndpointAuthMethod)}</div>
                            <div class="tiny">Status: ${client.enabled ? "enabled" : "disabled"}</div>
                          </div>
                        `
                      )
                      .join("")}
                    <form method="post" action="${escapeHtml(`${getAdminPath(config)}/clients`)}" class="card">
                      <div class="title">Create or update client</div>
                      <input type="hidden" name="realm" value="${escapeHtml(realm.name)}" />
                      <label>Client ID<input name="clientId" /></label>
                      <label>Client secret<input name="clientSecret" /></label>
                      <label>Redirect URIs<input name="redirectUris" placeholder="http://localhost:*/api/auth/callback/keycloak" /></label>
                      <label>Logout redirect URIs<input name="postLogoutRedirectUris" placeholder="http://localhost:*/login" /></label>
                      <label>Allowed scopes<input name="allowedScopes" value="openid profile email offline_access" /></label>
                      <label style="display:flex;gap:8px;align-items:center;"><input type="checkbox" name="public" checked /> Public client</label>
                      <label style="display:flex;gap:8px;align-items:center;"><input type="checkbox" name="requirePkce" checked /> Require PKCE</label>
                      <label style="display:flex;gap:8px;align-items:center;"><input type="checkbox" name="requireNonce" checked /> Require nonce</label>
                      <button type="submit">Save client</button>
                    </form>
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
              .flash { border-radius: 20px; padding: 14px 16px; font-size: 14px; }
              .flash.success { border: 1px solid #bbf7d0; background: #f0fdf4; color: #166534; }
              .flash.error { border: 1px solid #fecaca; background: #fef2f2; color: #b91c1c; }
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
                ${
                  flashStatus && flashMessage
                    ? `<div class="flash ${escapeHtml(flashStatus)}" style="margin-top:16px;">${escapeHtml(flashMessage)}</div>`
                    : ""
                }
                <div style="display:flex;gap:12px;flex-wrap:wrap;margin-top:18px;">
                  <form method="post" action="${escapeHtml(`${getAdminPath(config)}/import`)}">
                    <button type="submit">Import realm.json</button>
                  </form>
                  <a class="pill" href="${escapeHtml(`${getAdminPath(config)}/export`)}">Export current realm config</a>
                  <a class="pill" href="${escapeHtml(`${getAdminPath(config)}/events`)}">Open audit log</a>
                  <form method="post" action="${escapeHtml(`${getAdminPath(config)}/export/save`)}">
                    <button type="submit">Save current state to realm.json</button>
                  </form>
                </div>
              </section>
              <section class="stats">
                <div class="panel"><div class="muted">Authorization codes</div><div class="title" style="font-size:36px;margin-top:8px;">${snapshot.tokenCounts.authorizationCodes}</div></div>
                <div class="panel"><div class="muted">Access tokens</div><div class="title" style="font-size:36px;margin-top:8px;">${snapshot.tokenCounts.accessTokens}</div></div>
                <div class="panel"><div class="muted">Refresh tokens</div><div class="title" style="font-size:36px;margin-top:8px;">${snapshot.tokenCounts.refreshTokens}</div></div>
              </section>
              <section class="panel">
                <div class="eyebrow">Session Controls</div>
                <div class="stack">
                  ${
                    snapshot.sessions.length
                      ? snapshot.sessions
                          .map(
                            (session) => `
                              <div class="card">
                                <div class="title">${escapeHtml(session.sessionState)}</div>
                                <div class="muted">${escapeHtml(session.clientId)} · ${escapeHtml(session.userSub)}</div>
                                <div class="tiny">realm: ${escapeHtml(session.realmName)} · scope: ${escapeHtml(session.scope)}</div>
                                <form method="post" action="${escapeHtml(`${getAdminPath(config)}/sessions/revoke`)}" style="margin-top:10px;">
                                  <input type="hidden" name="sessionState" value="${escapeHtml(session.sessionState)}" />
                                  <button type="submit">Revoke session</button>
                                </form>
                              </div>
                            `
                          )
                          .join("")
                      : `<div class="card"><div class="muted">No active sessions.</div></div>`
                  }
                </div>
              </section>
              <section class="panel">
                <div class="eyebrow">Token Controls</div>
                <div class="stack">
                  ${
                    snapshot.accessTokens.length
                      ? snapshot.accessTokens
                          .map(
                            (token) => `
                              <div class="card">
                                <div class="title">${escapeHtml(token.token.slice(0, 24))}...</div>
                                <div class="muted">${escapeHtml(token.clientId)} · ${escapeHtml(token.userSub)}</div>
                                <div class="tiny">session: ${escapeHtml(token.sessionState)} · exp: ${String(token.expiresAt)}</div>
                                <form method="post" action="${escapeHtml(`${getAdminPath(config)}/tokens/revoke`)}" style="margin-top:10px;">
                                  <input type="hidden" name="token" value="${escapeHtml(token.token)}" />
                                  <button type="submit">Revoke token</button>
                                </form>
                              </div>
                            `
                          )
                          .join("")
                      : `<div class="card"><div class="muted">No active access tokens.</div></div>`
                  }
                </div>
              </section>
              <section class="panel">
                <div class="eyebrow">Recent Events</div>
                <div class="stack">
                  ${
                    snapshot.events.length
                      ? snapshot.events
                          .map(
                            (event) => `
                              <div class="card">
                                <div class="title">${escapeHtml(event.type)} · ${escapeHtml(event.status)}</div>
                                <div class="muted">${escapeHtml(event.message)}</div>
                                <div class="tiny">${escapeHtml(formatDateTime(event.timestamp))}${event.realmName ? ` · realm: ${escapeHtml(event.realmName)}` : ""}</div>
                              </div>
                            `
                          )
                          .join("")
                      : `<div class="card"><div class="muted">No events recorded yet.</div></div>`
                  }
                </div>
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
          enabled: user.enabled !== false,
        })),
        clients: realm.clients.map((client) => ({
          clientId: client.clientId,
          public: client.public ?? false,
          enabled: client.enabled !== false,
          tokenEndpointAuthMethod: getClientAuthMethod(client),
          requirePkce: client.requirePkce ?? false,
          requireNonce: client.requireNonce ?? false,
          allowedScopes: client.allowedScopes ?? [],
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
          users: (realm.users ?? []).slice(0, 3).map((user) => ({
            sub: user.sub,
            email: user.email,
            name: user.name,
            preferredUsername: user.preferredUsername,
            enabled: user.enabled !== false,
          })),
          clients: realm.clients.slice(0, 3).map((client) => ({
            clientId: client.clientId,
            public: client.public ?? false,
            enabled: client.enabled !== false,
            tokenEndpointAuthMethod: getClientAuthMethod(client),
          })),
        })),
        sessions: Object.entries(store.refreshTokens).map(([token, record]) => ({
          token,
          realmName: record.realmName,
          clientId: record.clientId,
          userSub: record.userSub,
          sessionState: record.sessionState,
          authTime: record.authTime,
          scope: record.scope,
        })),
        accessTokens: Object.entries(store.accessTokens).map(([token, record]) => ({
          token,
          realmName: record.realmName,
          clientId: record.clientId,
          userSub: record.userSub,
          sessionState: record.sessionState,
          expiresAt: record.expiresAt,
          scope: record.scope,
        })),
        tokenCounts: {
          authorizationCodes: Object.keys(store.authorizationCodes).length,
          accessTokens: Object.keys(store.accessTokens).length,
          refreshTokens: Object.keys(store.refreshTokens).length,
        },
        events: store.auditEvents.slice(0, 8),
      };
    },

    async importRealms(realms: MiniKeycloakRealm[]) {
      const store = await storeAccess.read();
      store.realms = realms;
      store.authorizationCodes = {};
      store.accessTokens = {};
      store.refreshTokens = {};
      appendAuditEvent(store, {
        type: "admin.realm.import",
        status: "success",
        message: `Imported ${realms.length} realm configuration entries from realm.json.`,
      });
      await storeAccess.write(store);
    },

    async getRealm(realmName?: string) {
      const store = await storeAccess.read();
      return (
        store.realms.find((realm) => realm.name === realmName) ??
        store.realms[0] ??
        null
      );
    },

    async recordEvent(event: Omit<MiniKeycloakAuditEvent, "id" | "timestamp">) {
      const store = await storeAccess.read();
      appendAuditEvent(store, event);
      await storeAccess.write(store);
    },

    async realmDetailPage(req: Request) {
      const url = new URL(req.url);
      const store = await storeAccess.read();
      const realm = getRealmForRequest(req, config, store.realms);

      if (!realm) {
        return new Response("Realm not found", { status: 404 });
      }

      const flashStatus = url.searchParams.get("status");
      const flashMessage = url.searchParams.get("message");
      const realmPath = getAdminRealmPath(config, realm.name);
      const events = store.auditEvents.filter((event) => event.realmName === realm.name).slice(0, 20);

      const html = `<!doctype html>
        <html lang="en">
          <head>
            <meta charset="utf-8" />
            <meta name="viewport" content="width=device-width, initial-scale=1" />
            <title>${escapeHtml(realm.name)} · mini-keycloak</title>
            <style>
              body { margin: 0; font-family: ui-sans-serif, system-ui, sans-serif; background: #f4f4f5; color: #18181b; }
              main { max-width: 1100px; margin: 0 auto; padding: 40px 24px; display:grid; gap:24px; }
              .panel { background: white; border: 1px solid #e4e4e7; border-radius: 28px; padding: 28px; box-shadow: 0 8px 30px rgba(0,0,0,0.04); }
              .stack { display:grid; gap:14px; }
              .grid { display:grid; gap:24px; grid-template-columns: repeat(2, 1fr); }
              .card { border: 1px solid #e4e4e7; background: #fafafa; border-radius: 20px; padding: 16px; }
              .title { font-weight: 600; color: #18181b; }
              .muted { font-size: 14px; color: #52525b; margin-top: 4px; }
              .tiny { font-size: 12px; color: #71717a; margin-top: 8px; }
              .flash { border-radius: 20px; padding: 14px 16px; font-size: 14px; }
              .flash.success { border: 1px solid #bbf7d0; background: #f0fdf4; color: #166534; }
              .flash.error { border: 1px solid #fecaca; background: #fef2f2; color: #b91c1c; }
              .pill { border: 1px solid #d4d4d8; border-radius: 999px; padding: 10px 16px; color: #27272a; text-decoration:none; display:inline-block; }
              label { display:block; font-size:14px; color:#3f3f46; }
              input { width:100%; box-sizing:border-box; margin-top:8px; padding:12px 14px; border-radius:16px; border:1px solid #d4d4d8; }
              button { border:0; border-radius:999px; background:#18181b; color:white; padding:12px 16px; cursor:pointer; }
              @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
            </style>
          </head>
          <body>
            <main>
              <section class="panel">
                <div style="display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;align-items:start;">
                  <div>
                    <div class="muted"><a href="${escapeHtml(getAdminPath(config))}">Admin overview</a></div>
                    <h1 style="margin:8px 0 0;">Realm: ${escapeHtml(realm.name)}</h1>
                    <p class="muted">${realm.users?.length ?? 0} users · ${realm.clients.length} clients</p>
                  </div>
                  <div style="display:flex;gap:12px;flex-wrap:wrap;">
                    <a class="pill" href="${escapeHtml(`${getAdminPath(config)}/export?realm=${encodeURIComponent(realm.name)}`)}">Download export</a>
                    <a class="pill" href="${escapeHtml(`${getRealmLoginPath(config, realm.name)}`)}">Open login</a>
                  </div>
                </div>
                ${flashStatus && flashMessage ? `<div class="flash ${escapeHtml(flashStatus)}" style="margin-top:16px;">${escapeHtml(flashMessage)}</div>` : ""}
              </section>
              <section class="grid">
                <section class="panel">
                  <div class="title" style="margin-bottom:14px;">Users</div>
                  <div class="stack">
                    ${(realm.users ?? []).map((user) => `
                      <div class="card">
                        <div class="title"><a href="${escapeHtml(getAdminUserPath(config, realm.name, user.sub))}">${escapeHtml(user.name)}</a></div>
                        <div class="muted">${escapeHtml(user.preferredUsername)} · ${escapeHtml(user.email)}</div>
                        <div class="tiny">${user.enabled === false ? "Disabled" : "Enabled"} · sub: ${escapeHtml(user.sub)}</div>
                      </div>
                    `).join("") || `<div class="card"><div class="muted">No users.</div></div>`}
                    <form method="post" action="${escapeHtml(`${getAdminPath(config)}/users`)}" class="card">
                      <div class="title">Create or update user</div>
                      <input type="hidden" name="realm" value="${escapeHtml(realm.name)}" />
                      <label>Name<input name="name" placeholder="Navneet Demo" /></label>
                      <label>Username<input name="preferredUsername" placeholder="navneet" /></label>
                      <label>Email<input name="email" placeholder="navneet@test.com" /></label>
                      <label>Password<input name="password" type="password" value="123456" /></label>
                      <button type="submit">Save user</button>
                    </form>
                  </div>
                </section>
                <section class="panel">
                  <div class="title" style="margin-bottom:14px;">Clients</div>
                  <div class="stack">
                    ${realm.clients.map((client) => `
                      <div class="card">
                        <div class="title"><a href="${escapeHtml(getAdminClientPath(config, realm.name, client.clientId))}">${escapeHtml(client.clientId)}</a></div>
                        <div class="muted">${client.public ? "Public" : "Confidential"} · ${escapeHtml(getClientAuthMethod(client))}</div>
                        <div class="tiny">${client.enabled === false ? "Disabled" : "Enabled"} · scopes: ${escapeHtml((client.allowedScopes ?? []).join(" "))}</div>
                      </div>
                    `).join("")}
                    <form method="post" action="${escapeHtml(`${getAdminPath(config)}/clients`)}" class="card">
                      <div class="title">Create or update client</div>
                      <input type="hidden" name="realm" value="${escapeHtml(realm.name)}" />
                      <label>Client ID<input name="clientId" /></label>
                      <label>Client secret<input name="clientSecret" /></label>
                      <label>Redirect URIs<input name="redirectUris" placeholder="http://localhost:*/api/auth/callback/keycloak" /></label>
                      <label>Logout redirect URIs<input name="postLogoutRedirectUris" placeholder="http://localhost:*/login" /></label>
                      <label>Allowed scopes<input name="allowedScopes" value="openid profile email offline_access" /></label>
                      <label style="display:flex;gap:8px;align-items:center;"><input type="checkbox" name="public" checked /> Public client</label>
                      <label style="display:flex;gap:8px;align-items:center;"><input type="checkbox" name="requirePkce" checked /> Require PKCE</label>
                      <label style="display:flex;gap:8px;align-items:center;"><input type="checkbox" name="requireNonce" checked /> Require nonce</label>
                      <button type="submit">Save client</button>
                    </form>
                  </div>
                </section>
              </section>
              <section class="panel">
                <div class="title" style="margin-bottom:14px;">Recent realm events</div>
                <div class="stack">
                  ${events.map((event) => `
                    <div class="card">
                      <div class="title">${escapeHtml(event.type)}</div>
                      <div class="muted">${escapeHtml(event.message)}</div>
                      <div class="tiny">${escapeHtml(formatDateTime(event.timestamp))}${event.clientId ? ` · client: ${escapeHtml(event.clientId)}` : ""}${event.userSub ? ` · user: ${escapeHtml(event.userSub)}` : ""}</div>
                    </div>
                  `).join("") || `<div class="card"><div class="muted">No events recorded for this realm yet.</div></div>`}
                </div>
              </section>
            </main>
          </body>
        </html>`;

      return new Response(html, {
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    },

    async userDetailPage(req: Request) {
      const url = new URL(req.url);
      const store = await storeAccess.read();
      const realm = getRealmForRequest(req, config, store.realms);
      const userSub = decodeURIComponent(url.pathname.split("/").pop() ?? "");
      const user = realm ? getUserFromRealm(realm, userSub) : null;

      if (!realm || !user) {
        return new Response("User not found", { status: 404 });
      }

      const userPath = getAdminUserPath(config, realm.name, user.sub);
      const events = store.auditEvents.filter((event) => event.realmName === realm.name && event.userSub === user.sub).slice(0, 20);

      const html = `<!doctype html><html lang="en"><head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" /><title>${escapeHtml(user.name)} · mini-keycloak</title><style>
        body { margin:0; font-family:ui-sans-serif, system-ui, sans-serif; background:#f4f4f5; color:#18181b; }
        main { max-width:980px; margin:0 auto; padding:40px 24px; display:grid; gap:24px; }
        .panel { background:white; border:1px solid #e4e4e7; border-radius:28px; padding:28px; box-shadow:0 8px 30px rgba(0,0,0,.04); }
        .grid { display:grid; gap:24px; grid-template-columns:1fr 1fr; }
        .card { border:1px solid #e4e4e7; background:#fafafa; border-radius:20px; padding:16px; }
        .title { font-weight:600; } .muted { font-size:14px; color:#52525b; margin-top:4px; } .tiny { font-size:12px; color:#71717a; margin-top:8px; }
        label { display:block; font-size:14px; color:#3f3f46; } input { width:100%; box-sizing:border-box; margin-top:8px; padding:12px 14px; border-radius:16px; border:1px solid #d4d4d8; }
        button { border:0; border-radius:999px; background:#18181b; color:white; padding:12px 16px; cursor:pointer; }
        .flash { border-radius:20px; padding:14px 16px; font-size:14px; } .flash.success { border:1px solid #bbf7d0; background:#f0fdf4; color:#166534; } .flash.error { border:1px solid #fecaca; background:#fef2f2; color:#b91c1c; }
        @media (max-width: 900px) { .grid { grid-template-columns:1fr; } }
      </style></head><body><main>
        <section class="panel">
          <div class="muted"><a href="${escapeHtml(getAdminRealmPath(config, realm.name))}">Back to realm</a></div>
          <h1 style="margin:8px 0 0;">${escapeHtml(user.name)}</h1>
          <div class="muted">${escapeHtml(user.preferredUsername)} · ${escapeHtml(user.email)}</div>
          <div class="tiny">${user.enabled === false ? "Disabled" : "Enabled"} · sub: ${escapeHtml(user.sub)}</div>
          ${url.searchParams.get("status") && url.searchParams.get("message") ? `<div class="flash ${escapeHtml(url.searchParams.get("status") ?? "")}" style="margin-top:16px;">${escapeHtml(url.searchParams.get("message") ?? "")}</div>` : ""}
        </section>
        <section class="grid">
          <section class="panel">
            <div class="title" style="margin-bottom:14px;">User controls</div>
            <div style="display:flex;gap:12px;flex-wrap:wrap;">
              <form method="post" action="${escapeHtml(`${getAdminPath(config)}/users/toggle`)}">
                <input type="hidden" name="realm" value="${escapeHtml(realm.name)}" />
                <input type="hidden" name="userSub" value="${escapeHtml(user.sub)}" />
                <button type="submit">${user.enabled === false ? "Enable" : "Disable"} user</button>
              </form>
              <form method="post" action="${escapeHtml(`${getAdminPath(config)}/users/delete`)}" onsubmit="return confirm('Delete user ${escapeHtml(user.preferredUsername)}?')">
                <input type="hidden" name="realm" value="${escapeHtml(realm.name)}" />
                <input type="hidden" name="userSub" value="${escapeHtml(user.sub)}" />
                <button type="submit">Delete user</button>
              </form>
            </div>
            <form method="post" action="${escapeHtml(`${getAdminPath(config)}/users/password`)}" class="card" style="margin-top:16px;">
              <div class="title">Reset password</div>
              <input type="hidden" name="realm" value="${escapeHtml(realm.name)}" />
              <input type="hidden" name="userSub" value="${escapeHtml(user.sub)}" />
              <label>New password<input name="password" type="password" value="123456" /></label>
              <button type="submit">Update password</button>
            </form>
          </section>
          <section class="panel">
            <div class="title" style="margin-bottom:14px;">Recent events</div>
            <div style="display:grid;gap:12px;">
              ${events.map((event) => `<div class="card"><div class="title">${escapeHtml(event.type)}</div><div class="muted">${escapeHtml(event.message)}</div><div class="tiny">${escapeHtml(formatDateTime(event.timestamp))}</div></div>`).join("") || `<div class="card"><div class="muted">No user-specific events yet.</div></div>`}
            </div>
          </section>
        </section>
      </main></body></html>`;

      return new Response(html, {
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    },

    async clientDetailPage(req: Request) {
      const url = new URL(req.url);
      const store = await storeAccess.read();
      const realm = getRealmForRequest(req, config, store.realms);
      const clientId = decodeURIComponent(url.pathname.split("/").pop() ?? "");
      const client = realm ? getClient(realm, clientId) : null;

      if (!realm || !client) {
        return new Response("Client not found", { status: 404 });
      }

      const events = store.auditEvents.filter((event) => event.realmName === realm.name && event.clientId === client.clientId).slice(0, 20);
      const html = `<!doctype html><html lang="en"><head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" /><title>${escapeHtml(client.clientId)} · mini-keycloak</title><style>
        body { margin:0; font-family:ui-sans-serif, system-ui, sans-serif; background:#f4f4f5; color:#18181b; }
        main { max-width:980px; margin:0 auto; padding:40px 24px; display:grid; gap:24px; }
        .panel { background:white; border:1px solid #e4e4e7; border-radius:28px; padding:28px; box-shadow:0 8px 30px rgba(0,0,0,.04); }
        .grid { display:grid; gap:24px; grid-template-columns:1fr 1fr; }
        .card { border:1px solid #e4e4e7; background:#fafafa; border-radius:20px; padding:16px; }
        .title { font-weight:600; } .muted { font-size:14px; color:#52525b; margin-top:4px; } .tiny { font-size:12px; color:#71717a; margin-top:8px; }
        button { border:0; border-radius:999px; background:#18181b; color:white; padding:12px 16px; cursor:pointer; }
        .flash { border-radius:20px; padding:14px 16px; font-size:14px; } .flash.success { border:1px solid #bbf7d0; background:#f0fdf4; color:#166534; } .flash.error { border:1px solid #fecaca; background:#fef2f2; color:#b91c1c; }
        @media (max-width: 900px) { .grid { grid-template-columns:1fr; } }
      </style></head><body><main>
        <section class="panel">
          <div class="muted"><a href="${escapeHtml(getAdminRealmPath(config, realm.name))}">Back to realm</a></div>
          <h1 style="margin:8px 0 0;">${escapeHtml(client.clientId)}</h1>
          <div class="muted">${client.public ? "Public" : "Confidential"} · ${escapeHtml(getClientAuthMethod(client))}</div>
          <div class="tiny">${client.enabled === false ? "Disabled" : "Enabled"} · scopes: ${escapeHtml((client.allowedScopes ?? []).join(" "))}</div>
          ${url.searchParams.get("status") && url.searchParams.get("message") ? `<div class="flash ${escapeHtml(url.searchParams.get("status") ?? "")}" style="margin-top:16px;">${escapeHtml(url.searchParams.get("message") ?? "")}</div>` : ""}
        </section>
        <section class="grid">
          <section class="panel">
            <div class="title" style="margin-bottom:14px;">Client controls</div>
            <div class="card">
              <div class="tiny">Redirect URIs: ${escapeHtml((client.redirectUris ?? []).join(", "))}</div>
              <div class="tiny">Logout URIs: ${escapeHtml((client.postLogoutRedirectUris ?? []).join(", "))}</div>
              <div class="tiny">PKCE: ${client.requirePkce ? "required" : "optional"} · Nonce: ${client.requireNonce ? "required" : "optional"}</div>
            </div>
            <div style="display:flex;gap:12px;flex-wrap:wrap;margin-top:16px;">
              <form method="post" action="${escapeHtml(`${getAdminPath(config)}/clients/toggle`)}">
                <input type="hidden" name="realm" value="${escapeHtml(realm.name)}" />
                <input type="hidden" name="clientId" value="${escapeHtml(client.clientId)}" />
                <button type="submit">${client.enabled === false ? "Enable" : "Disable"} client</button>
              </form>
              ${!client.public ? `<form method="post" action="${escapeHtml(`${getAdminPath(config)}/clients/secret`)}"><input type="hidden" name="realm" value="${escapeHtml(realm.name)}" /><input type="hidden" name="clientId" value="${escapeHtml(client.clientId)}" /><button type="submit">Regenerate secret</button></form>` : ""}
              <form method="post" action="${escapeHtml(`${getAdminPath(config)}/clients/delete`)}" onsubmit="return confirm('Delete client ${escapeHtml(client.clientId)}?')"><input type="hidden" name="realm" value="${escapeHtml(realm.name)}" /><input type="hidden" name="clientId" value="${escapeHtml(client.clientId)}" /><button type="submit">Delete client</button></form>
            </div>
          </section>
          <section class="panel">
            <div class="title" style="margin-bottom:14px;">Recent events</div>
            <div style="display:grid;gap:12px;">
              ${events.map((event) => `<div class="card"><div class="title">${escapeHtml(event.type)}</div><div class="muted">${escapeHtml(event.message)}</div><div class="tiny">${escapeHtml(formatDateTime(event.timestamp))}</div></div>`).join("") || `<div class="card"><div class="muted">No client-specific events yet.</div></div>`}
            </div>
          </section>
        </section>
      </main></body></html>`;

      return new Response(html, {
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    },

    async eventsPage(req: Request) {
      const url = new URL(req.url);
      const store = await storeAccess.read();
      const selectedRealm = url.searchParams.get("realm");
      const events = store.auditEvents.filter((event) => !selectedRealm || event.realmName === selectedRealm);

      const html = `<!doctype html><html lang="en"><head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" /><title>Events · mini-keycloak</title><style>
        body { margin:0; font-family:ui-sans-serif, system-ui, sans-serif; background:#f4f4f5; color:#18181b; }
        main { max-width:980px; margin:0 auto; padding:40px 24px; display:grid; gap:24px; }
        .panel { background:white; border:1px solid #e4e4e7; border-radius:28px; padding:28px; box-shadow:0 8px 30px rgba(0,0,0,.04); }
        .stack { display:grid; gap:12px; }
        .card { border:1px solid #e4e4e7; background:#fafafa; border-radius:20px; padding:16px; }
        .title { font-weight:600; } .muted { font-size:14px; color:#52525b; margin-top:4px; } .tiny { font-size:12px; color:#71717a; margin-top:8px; }
      </style></head><body><main>
        <section class="panel">
          <div class="muted"><a href="${escapeHtml(getAdminPath(config))}">Admin overview</a></div>
          <h1 style="margin:8px 0 0;">Audit events</h1>
          <p class="muted">Admin changes and auth lifecycle activity are recorded here.</p>
        </section>
        <section class="panel"><div class="stack">
          ${events.map((event) => `<div class="card"><div class="title">${escapeHtml(event.type)} · ${escapeHtml(event.status)}</div><div class="muted">${escapeHtml(event.message)}</div><div class="tiny">${escapeHtml(formatDateTime(event.timestamp))}${event.realmName ? ` · realm: ${escapeHtml(event.realmName)}` : ""}${event.clientId ? ` · client: ${escapeHtml(event.clientId)}` : ""}${event.userSub ? ` · user: ${escapeHtml(event.userSub)}` : ""}</div></div>`).join("") || `<div class="card"><div class="muted">No events yet.</div></div>`}
        </div></section>
      </main></body></html>`;

      return new Response(html, {
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    },

    async createUser(req: Request) {
      const form = new URLSearchParams(await req.text());
      const realmName = form.get("realm");
      const store = await storeAccess.read();
      const realm = store.realms.find((entry) => entry.name === realmName);

      if (!realm) {
        return new Response("Invalid realm", { status: 400 });
      }

      const preferredUsername = form.get("preferredUsername")?.trim();
      const email = form.get("email")?.trim();

      if (!preferredUsername || !email) {
        appendAuditEvent(store, {
          type: "admin.user.save",
          realmName: realm.name,
          status: "error",
          message: "User save failed because username or email was missing.",
        });
        await storeAccess.write(store);
        return createAdminRedirect(config, {
          status: "error",
          message: "User save failed: username and email are required.",
        });
      }

      const name = form.get("name")?.trim() || preferredUsername;
      const password = form.get("password")?.trim() || undefined;
      realm.users = realm.users ?? [];
      const existingUser = realm.users.find(
        (user) =>
          user.preferredUsername === preferredUsername || user.email === email
      );

      const nextUser = {
        sub: existingUser?.sub ?? randomValue("user"),
        preferredUsername,
        email,
        name,
        password,
        enabled: existingUser?.enabled ?? true,
      };

      if (existingUser) {
        realm.users = realm.users.map((user) =>
          user.sub === existingUser.sub ? nextUser : user
        );
      } else {
        realm.users.push(nextUser);
      }
      appendAuditEvent(store, {
        type: existingUser ? "admin.user.update" : "admin.user.create",
        realmName: realm.name,
        userSub: nextUser.sub,
        status: "success",
        message: existingUser
          ? `Updated user ${preferredUsername}.`
          : `Created user ${preferredUsername}.`,
      });
      await storeAccess.write(store);

      return createAdminRedirect(config, {
        status: "success",
        message: existingUser
          ? `Updated user ${preferredUsername}.`
          : `Created user ${preferredUsername}.`,
      });
    },

    async deleteUser(req: Request) {
      const form = new URLSearchParams(await req.text());
      const realmName = form.get("realm");
      const userSub = form.get("userSub");
      const store = await storeAccess.read();
      const realm = store.realms.find((entry) => entry.name === realmName);

      if (!realm || !userSub) {
        return new Response("Invalid request", { status: 400 });
      }

      const beforeCount = (realm.users ?? []).length;
      realm.users = (realm.users ?? []).filter((user) => user.sub !== userSub);
      appendAuditEvent(store, {
        type:
          beforeCount === (realm.users ?? []).length
            ? "admin.user.delete"
            : "admin.user.delete",
        realmName: realm.name,
        userSub,
        status: beforeCount === (realm.users ?? []).length ? "error" : "success",
        message:
          beforeCount === (realm.users ?? []).length
            ? "Delete user failed: user was not found."
            : `Deleted user ${userSub}.`,
      });
      await storeAccess.write(store);

      return createAdminRedirect(config, {
        status: beforeCount === (realm.users ?? []).length ? "error" : "success",
        message:
          beforeCount === (realm.users ?? []).length
            ? "Delete user failed: user was not found."
            : `Deleted user ${userSub}.`,
      });
    },

    async toggleUser(req: Request) {
      const form = new URLSearchParams(await req.text());
      const realmName = form.get("realm");
      const userSub = form.get("userSub");
      const store = await storeAccess.read();
      const realm = store.realms.find((entry) => entry.name === realmName);
      const user = realm?.users?.find((entry) => entry.sub === userSub);

      if (!realm || !user) {
        return createAdminRedirect(config, {
          status: "error",
          message: "Toggle user failed: user was not found.",
        });
      }

      user.enabled = user.enabled === false ? true : false;
      appendAuditEvent(store, {
        type: "admin.user.toggle",
        realmName: realm.name,
        userSub: user.sub,
        status: "success",
        message: `${user.enabled === false ? "Disabled" : "Enabled"} user ${user.preferredUsername}.`,
      });
      await storeAccess.write(store);

      return createAdminRedirect(config, {
        status: "success",
        message: `${user.enabled === false ? "Disabled" : "Enabled"} user ${user.preferredUsername}.`,
      });
    },

    async updateUserPassword(req: Request) {
      const form = new URLSearchParams(await req.text());
      const realmName = form.get("realm");
      const userSub = form.get("userSub");
      const password = form.get("password")?.trim();
      const store = await storeAccess.read();
      const realm = store.realms.find((entry) => entry.name === realmName);
      const user = realm?.users?.find((entry) => entry.sub === userSub);

      if (!realm || !user) {
        return createAdminRedirect(config, {
          status: "error",
          message: "Password update failed: user was not found.",
          path: realmName && userSub ? getAdminUserPath(config, realmName, userSub) : getAdminPath(config),
        });
      }

      if (!password) {
        appendAuditEvent(store, {
          type: "admin.user.password.reset",
          realmName: realm.name,
          userSub: user.sub,
          status: "error",
          message: `Password update failed for ${user.preferredUsername}: password was empty.`,
        });
        await storeAccess.write(store);
        return createAdminRedirect(config, {
          status: "error",
          message: "Password update failed: new password is required.",
          path: getAdminUserPath(config, realm.name, user.sub),
        });
      }

      user.password = password;
      appendAuditEvent(store, {
        type: "admin.user.password.reset",
        realmName: realm.name,
        userSub: user.sub,
        status: "success",
        message: `Reset password for ${user.preferredUsername}.`,
      });
      await storeAccess.write(store);

      return createAdminRedirect(config, {
        status: "success",
        message: `Updated password for ${user.preferredUsername}.`,
        path: getAdminUserPath(config, realm.name, user.sub),
      });
    },

    async createClient(req: Request) {
      const form = new URLSearchParams(await req.text());
      const realmName = form.get("realm");
      const store = await storeAccess.read();
      const realm = store.realms.find((entry) => entry.name === realmName);

      if (!realm) {
        return new Response("Invalid realm", { status: 400 });
      }

      const clientId = form.get("clientId")?.trim();

      if (!clientId) {
        appendAuditEvent(store, {
          type: "admin.client.save",
          realmName: realm.name,
          status: "error",
          message: "Client save failed because client ID was missing.",
        });
        await storeAccess.write(store);
        return createAdminRedirect(config, {
          status: "error",
          message: "Client save failed: client ID is required.",
        });
      }

      const clientSecret = form.get("clientSecret")?.trim() || undefined;
      const isPublic = form.get("public") === "on";
      const redirectUris = (form.get("redirectUris") ?? "")
        .split(/[,\n]/)
        .map((entry) => entry.trim())
        .filter(Boolean);
      const postLogoutRedirectUris = (form.get("postLogoutRedirectUris") ?? "")
        .split(/[,\n]/)
        .map((entry) => entry.trim())
        .filter(Boolean);
      const allowedScopes = (form.get("allowedScopes") ?? "")
        .split(/[,\s]+/)
        .map((entry) => entry.trim())
        .filter(Boolean);
      const tokenEndpointAuthMethod: MiniKeycloakClient["tokenEndpointAuthMethod"] =
        isPublic
          ? "none"
          : clientSecret
            ? "client_secret_basic"
            : "client_secret_post";
      const existingClientIndex = realm.clients.findIndex(
        (client) => client.clientId === clientId
      );

      const nextClient = {
        clientId,
        clientSecret: clientSecret || undefined,
        public: isPublic,
        enabled:
          existingClientIndex >= 0
            ? realm.clients[existingClientIndex]?.enabled ?? true
            : true,
        tokenEndpointAuthMethod,
        redirectUris,
        postLogoutRedirectUris,
        requirePkce: form.get("requirePkce") === "on",
        requireNonce: form.get("requireNonce") === "on",
        allowedScopes,
      };

      if (existingClientIndex >= 0) {
        realm.clients[existingClientIndex] = nextClient;
      } else {
        realm.clients.push(nextClient);
      }
      appendAuditEvent(store, {
        type: existingClientIndex >= 0 ? "admin.client.update" : "admin.client.create",
        realmName: realm.name,
        clientId,
        status: "success",
        message:
          existingClientIndex >= 0
            ? `Updated client ${clientId}.`
            : `Created client ${clientId}.`,
      });
      await storeAccess.write(store);

      return createAdminRedirect(config, {
        status: "success",
        message:
          existingClientIndex >= 0
            ? `Updated client ${clientId}.`
            : `Created client ${clientId}.`,
      });
    },

    async deleteClient(req: Request) {
      const form = new URLSearchParams(await req.text());
      const realmName = form.get("realm");
      const clientId = form.get("clientId");
      const store = await storeAccess.read();
      const realm = store.realms.find((entry) => entry.name === realmName);

      if (!realm || !clientId) {
        return new Response("Invalid request", { status: 400 });
      }

      const beforeCount = realm.clients.length;
      realm.clients = realm.clients.filter((client) => client.clientId !== clientId);
      appendAuditEvent(store, {
        type: "admin.client.delete",
        realmName: realm.name,
        clientId,
        status: beforeCount === realm.clients.length ? "error" : "success",
        message:
          beforeCount === realm.clients.length
            ? "Delete client failed: client was not found."
            : `Deleted client ${clientId}.`,
      });
      await storeAccess.write(store);

      return createAdminRedirect(config, {
        status: beforeCount === realm.clients.length ? "error" : "success",
        message:
          beforeCount === realm.clients.length
            ? "Delete client failed: client was not found."
            : `Deleted client ${clientId}.`,
      });
    },

    async toggleClient(req: Request) {
      const form = new URLSearchParams(await req.text());
      const realmName = form.get("realm");
      const clientId = form.get("clientId");
      const store = await storeAccess.read();
      const realm = store.realms.find((entry) => entry.name === realmName);
      const client = realm?.clients.find((entry) => entry.clientId === clientId);

      if (!realm || !client) {
        return createAdminRedirect(config, {
          status: "error",
          message: "Toggle client failed: client was not found.",
        });
      }

      client.enabled = client.enabled === false ? true : false;
      appendAuditEvent(store, {
        type: "admin.client.toggle",
        realmName: realm.name,
        clientId: client.clientId,
        status: "success",
        message: `${client.enabled === false ? "Disabled" : "Enabled"} client ${client.clientId}.`,
      });
      await storeAccess.write(store);

      return createAdminRedirect(config, {
        status: "success",
        message: `${client.enabled === false ? "Disabled" : "Enabled"} client ${client.clientId}.`,
      });
    },

    async regenerateClientSecret(req: Request) {
      const form = new URLSearchParams(await req.text());
      const realmName = form.get("realm");
      const clientId = form.get("clientId");
      const store = await storeAccess.read();
      const realm = store.realms.find((entry) => entry.name === realmName);
      const client = realm?.clients.find((entry) => entry.clientId === clientId);

      if (!realm || !client) {
        return createAdminRedirect(config, {
          status: "error",
          message: "Secret rotation failed: client was not found.",
        });
      }

      if (client.public) {
        appendAuditEvent(store, {
          type: "admin.client.secret.regenerate",
          realmName: realm.name,
          clientId: client.clientId,
          status: "error",
          message: `Secret rotation failed because ${client.clientId} is a public client.`,
        });
        await storeAccess.write(store);
        return createAdminRedirect(config, {
          status: "error",
          message: `Secret rotation failed: ${client.clientId} is a public client.`,
        });
      }

      client.clientSecret = randomValue("secret");
      appendAuditEvent(store, {
        type: "admin.client.secret.regenerate",
        realmName: realm.name,
        clientId: client.clientId,
        status: "success",
        message: `Regenerated secret for ${client.clientId}.`,
      });
      await storeAccess.write(store);

      return createAdminRedirect(config, {
        status: "success",
        message: `Regenerated secret for ${client.clientId}.`,
      });
    },

    async revokeSession(req: Request) {
      const form = new URLSearchParams(await req.text());
      const sessionState = form.get("sessionState");
      const store = await storeAccess.read();

      if (!sessionState) {
        return createAdminRedirect(config, {
          status: "error",
          message: "Session revoke failed: missing session state.",
        });
      }

      revokeTokensForSessionState(store, sessionState);
      appendAuditEvent(store, {
        type: "admin.session.revoke",
        status: "success",
        message: `Revoked session ${sessionState}.`,
      });
      await storeAccess.write(store);

      return createAdminRedirect(config, {
        status: "success",
        message: `Revoked session ${sessionState}.`,
      });
    },

    async revokeToken(req: Request) {
      const form = new URLSearchParams(await req.text());
      const token = form.get("token");
      const store = await storeAccess.read();

      if (!token) {
        return createAdminRedirect(config, {
          status: "error",
          message: "Token revoke failed: missing token.",
        });
      }

      revokeSingleToken(store, token);
      appendAuditEvent(store, {
        type: "admin.token.revoke",
        status: "success",
        message: `Revoked token ${token.slice(0, 12)}...`,
      });
      await storeAccess.write(store);

      return createAdminRedirect(config, {
        status: "success",
        message: "Revoked token.",
      });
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

      if (!user || !isUserEnabled(user) || (user.password && user.password !== password)) {
        appendAuditEvent(store, {
          type: "auth.login",
          realmName: realm.name,
          userSub: user?.sub,
          status: "error",
          message:
            user && user.enabled === false
              ? `Login blocked for disabled user ${user.preferredUsername}.`
              : `Login failed for ${username ?? "unknown-user"}.`,
        });
        await storeAccess.write(store);
        const redirectUrl = new URL(getRealmLoginPath(config, realm.name), url.origin);
        redirectUrl.searchParams.set(
          "error",
          user && user.enabled === false
            ? "User is disabled"
            : "Invalid username or password"
        );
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
      appendAuditEvent(store, {
        type: "auth.login",
        realmName: realm.name,
        clientId: transaction.clientId,
        userSub: user.sub,
        status: "success",
        message: `Logged in ${user.preferredUsername} for client ${transaction.clientId}.`,
      });
      await storeAccess.write(store);

      const callbackUrl = new URL(transaction.redirectUri);
      callbackUrl.searchParams.set("code", code);

      if (transaction.state) {
        callbackUrl.searchParams.set("state", transaction.state);
      }

        const response = createRedirectResponse(callbackUrl);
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

      if (!isClientEnabled(client)) {
        return new Response("Client is disabled", { status: 400 });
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

      if (!areScopesAllowed(scope, client.allowedScopes)) {
        return new Response("Scope not allowed for client", { status: 400 });
      }

      if (prompt && prompt !== "none") {
        return new Response("Unsupported prompt", { status: 400 });
      }

      const nonce = url.searchParams.get("nonce");
      const codeChallenge = url.searchParams.get("code_challenge");
      const codeChallengeMethod = url.searchParams.get("code_challenge_method");

      if (client.requireNonce && !nonce) {
        return new Response("Nonce is required for this client", {
          status: 400,
        });
      }

      if (client.requirePkce) {
        if (!codeChallenge) {
          return new Response("PKCE is required for this client", {
            status: 400,
          });
        }

        if (codeChallengeMethod !== "S256") {
          return new Response("This client requires PKCE S256", {
            status: 400,
          });
        }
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
          nonce,
          codeChallenge,
          codeChallengeMethod,
          prompt,
        });
        const response = createRedirectResponse(loginUrl);
        response.headers.append(
          "Set-Cookie",
          createCookie(transactionCookieName, transaction, {
            maxAge: 600,
            path: `${getIssuerBasePath(config).replace(/\/$/, "")}/realms/${realm.name}`,
          })
        );
        appendAuditEvent(store, {
          type: "auth.authorize",
          realmName: realm.name,
          clientId: client.clientId,
          status: "info",
          message: `Authorization request for ${client.clientId} redirected to issuer login.`,
        });
        await storeAccess.write(store);
        return response;
      }

      const code = createAuthorizeCode({
        store,
        clientId: client.clientId,
        realmName: realm.name,
        redirectUri,
        userSub: user.sub,
        scope,
        nonce: nonce ?? undefined,
        codeChallenge: codeChallenge ?? undefined,
        codeChallengeMethod: codeChallengeMethod ?? undefined,
      });
      appendAuditEvent(store, {
        type: "auth.authorize",
        realmName: realm.name,
        clientId: client.clientId,
        userSub: user.sub,
        status: "success",
        message: `Issued authorization code for ${client.clientId}.`,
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

      if (!isClientEnabled(client)) {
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

        if (!user || !isUserEnabled(user)) {
          return Response.json({ error: "invalid_grant" }, { status: 400 });
        }

        const resolvedUser = user;

        const payload = await issueTokenSet({
          store,
          clientId: record.clientId,
          realmName: realm.name,
          scope: record.scope,
          issuer,
          user: resolvedUser,
          authTime: record.authTime,
          sessionState: record.sessionState,
          nonce: record.nonce,
          existingRefreshToken: nextRefreshToken,
        });
        appendAuditEvent(store, {
          type: "token.refresh",
          realmName: realm.name,
          clientId: record.clientId,
          userSub: resolvedUser.sub,
          status: "success",
          message: `Refreshed tokens for ${record.clientId}.`,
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

      if (client.requireNonce && !record.nonce) {
        return Response.json({ error: "invalid_grant" }, { status: 400 });
      }

      if (client.requirePkce && !record.codeChallenge) {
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

      if (!user || !isUserEnabled(user)) {
        return Response.json({ error: "invalid_grant" }, { status: 400 });
      }

      const resolvedUser = user;

      delete store.authorizationCodes[code];

      const payload = await issueTokenSet({
        store,
        clientId: credentials.clientId,
        realmName: realm.name,
        scope: record.scope,
        issuer,
        user: resolvedUser,
        authTime: record.authTime,
        sessionState: record.sessionState,
        nonce: record.nonce,
      });
      appendAuditEvent(store, {
        type: "token.issue",
        realmName: realm.name,
        clientId: credentials.clientId,
        userSub: resolvedUser.sub,
        status: "success",
        message: `Issued tokens for ${credentials.clientId}.`,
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
        appendAuditEvent(store, {
          type: "auth.logout",
          realmName: realm.name,
          clientId: resolvedClient.clientId,
          status: "success",
          message: `Logged out session ${hintedSessionState}.`,
        });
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

      const response = createRedirectResponse(redirectUrl);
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
        appendAuditEvent(store, {
          type: "token.revoke",
          realmName: realm.name,
          clientId: client.clientId,
          status: "success",
          message: `Revoked token through revocation endpoint.`,
        });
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
