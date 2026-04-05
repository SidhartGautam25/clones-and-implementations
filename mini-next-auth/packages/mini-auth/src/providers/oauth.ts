import { clearCookie, getCookie } from "../shared/cookie.js";
import {
  Account,
  OAuthCheck,
  OAuthProviderInstance,
  OAuthTokens,
  User,
} from "../shared/types.js";

function base64UrlEncode(value: Uint8Array) {
  return Buffer.from(value)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function randomString(bytes = 32) {
  const buffer = new Uint8Array(bytes);
  crypto.getRandomValues(buffer);
  return base64UrlEncode(buffer);
}

async function sha256(value: string) {
  const encoded = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return base64UrlEncode(new Uint8Array(digest));
}

function setTransientCookie(name: string, value: string, maxAge = 900) {
  return `${name}=${value}; HttpOnly; Path=/; Max-Age=${maxAge}; SameSite=Lax`;
}

function createRedirectResponse(location: string) {
  return new Response(null, {
    status: 302,
    headers: {
      Location: location,
    },
  });
}

export function isOAuthProvider(
  provider: OAuthProviderInstance | { type: string } | null
): provider is OAuthProviderInstance {
  return Boolean(provider && provider.type === "oauth");
}

export async function createOAuthAuthorizationRequest(params: {
  provider: OAuthProviderInstance;
  origin: string;
  redirectTo?: string | null;
}) {
  const checks = new Set<OAuthCheck>(params.provider.checks);
  const redirectUri = `${params.origin}/api/auth/callback/${params.provider.id}`;

  const state = checks.has("state") ? randomString(24) : undefined;
  const nonce = checks.has("nonce") ? randomString(24) : undefined;
  const codeVerifier = checks.has("pkce") ? randomString(48) : undefined;
  const codeChallenge = codeVerifier ? await sha256(codeVerifier) : undefined;

  const authorizationUrl = await params.provider.createAuthorizationUrl({
    redirectUri,
    state,
    nonce,
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: codeChallenge ? "S256" : undefined,
  });

  const response = createRedirectResponse(
    typeof authorizationUrl === "string"
      ? authorizationUrl
      : authorizationUrl.toString()
  );

  if (state) {
    response.headers.append(
      "Set-Cookie",
      setTransientCookie(`mini-auth.state.${params.provider.id}`, state)
    );
  }

  if (codeVerifier) {
    response.headers.append(
      "Set-Cookie",
      setTransientCookie(`mini-auth.pkce.${params.provider.id}`, codeVerifier)
    );
  }

  if (nonce) {
    response.headers.append(
      "Set-Cookie",
      setTransientCookie(`mini-auth.nonce.${params.provider.id}`, nonce)
    );
  }

  if (params.redirectTo) {
    response.headers.append(
      "Set-Cookie",
      setTransientCookie(`mini-auth.callback-url.${params.provider.id}`, params.redirectTo)
    );
  }

  return response;
}

function getCallbackProviderId(req: Request) {
  const segments = new URL(req.url).pathname.split("/").filter(Boolean);
  const callbackIndex = segments.indexOf("callback");
  return callbackIndex >= 0 ? segments[callbackIndex + 1] ?? null : null;
}

function getCallbackRedirectUri(req: Request, providerId: string) {
  return `${new URL(req.url).origin}/api/auth/callback/${providerId}`;
}

export async function finishOAuthCallback(params: {
  req: Request;
  provider: OAuthProviderInstance;
}) {
  const url = new URL(params.req.url);
  const cookieHeader = params.req.headers.get("cookie");
  const redirectUri = getCallbackRedirectUri(params.req, params.provider.id);
  const checks = new Set<OAuthCheck>(params.provider.checks);

  const error = url.searchParams.get("error");
  if (error) {
    return {
      ok: false as const,
      error,
      clearCookies: [
        clearCookie(`mini-auth.state.${params.provider.id}`),
        clearCookie(`mini-auth.pkce.${params.provider.id}`),
        clearCookie(`mini-auth.nonce.${params.provider.id}`),
      ],
    };
  }

  const code = url.searchParams.get("code");
  if (!code) {
    return {
      ok: false as const,
      error: "Missing authorization code",
      clearCookies: [
        clearCookie(`mini-auth.state.${params.provider.id}`),
        clearCookie(`mini-auth.pkce.${params.provider.id}`),
        clearCookie(`mini-auth.nonce.${params.provider.id}`),
      ],
    };
  }

  const expectedState = getCookie(
    cookieHeader,
    `mini-auth.state.${params.provider.id}`
  );
  const state = url.searchParams.get("state");

  if (checks.has("state") && (!expectedState || !state || state !== expectedState)) {
    return {
      ok: false as const,
      error: "Invalid state",
      clearCookies: [
        clearCookie(`mini-auth.state.${params.provider.id}`),
        clearCookie(`mini-auth.pkce.${params.provider.id}`),
      ],
    };
  }

  const codeVerifier = getCookie(
    cookieHeader,
    `mini-auth.pkce.${params.provider.id}`
  );

  if (checks.has("pkce") && !codeVerifier) {
    return {
      ok: false as const,
      error: "Missing PKCE verifier",
      clearCookies: [
        clearCookie(`mini-auth.state.${params.provider.id}`),
        clearCookie(`mini-auth.pkce.${params.provider.id}`),
        clearCookie(`mini-auth.nonce.${params.provider.id}`),
      ],
    };
  }

  const nonce = getCookie(cookieHeader, `mini-auth.nonce.${params.provider.id}`);

  const tokens = await params.provider.exchangeCodeForTokens({
    code,
    redirectUri,
    codeVerifier: codeVerifier ?? undefined,
  });

  if (params.provider.validateTokens) {
    await params.provider.validateTokens({
      tokens,
      nonce: nonce ?? undefined,
    });
  }

  const profile = await params.provider.fetchUserProfile(tokens);
  const user = await mapOAuthProfileToUser(params.provider, profile, tokens);
  const account = buildAccount(params.provider.id, profile, tokens);
  const callbackUrl =
    getCookie(cookieHeader, `mini-auth.callback-url.${params.provider.id}`) ?? "/";

  return {
    ok: true as const,
    user,
    account,
    callbackUrl,
    clearCookies: [
      clearCookie(`mini-auth.state.${params.provider.id}`),
      clearCookie(`mini-auth.pkce.${params.provider.id}`),
      clearCookie(`mini-auth.nonce.${params.provider.id}`),
      clearCookie(`mini-auth.callback-url.${params.provider.id}`),
    ],
  };
}

function buildAccount(
  providerId: string,
  profile: Record<string, unknown>,
  tokens: OAuthTokens
): Account {
  return {
    type: "oidc",
    provider: providerId,
    providerAccountId:
      typeof profile.sub === "string"
        ? profile.sub
        : typeof profile.id === "string"
          ? profile.id
          : typeof profile.preferred_username === "string"
            ? profile.preferred_username
            : providerId,
    accessToken: tokens.accessToken,
    refreshToken:
      typeof tokens.refreshToken === "string" ? tokens.refreshToken : undefined,
    idToken: typeof tokens.idToken === "string" ? tokens.idToken : undefined,
    tokenType:
      typeof tokens.tokenType === "string" ? tokens.tokenType : undefined,
    expiresAt:
      typeof tokens.expiresAt === "number" ? tokens.expiresAt : undefined,
    scope: typeof tokens.scope === "string" ? tokens.scope : undefined,
    redirectUri:
      typeof tokens.redirectUri === "string" ? tokens.redirectUri : undefined,
    access_token: tokens.accessToken,
    refresh_token:
      typeof tokens.refreshToken === "string" ? tokens.refreshToken : undefined,
    id_token: typeof tokens.idToken === "string" ? tokens.idToken : undefined,
    token_type:
      typeof tokens.tokenType === "string" ? tokens.tokenType : undefined,
    expires_at:
      typeof tokens.expiresAt === "number"
        ? Math.floor(tokens.expiresAt / 1000)
        : undefined,
    session_state:
      typeof tokens.session_state === "string"
        ? tokens.session_state
        : undefined,
  };
}

async function mapOAuthProfileToUser(
  provider: OAuthProviderInstance,
  profile: Record<string, unknown>,
  tokens: OAuthTokens
): Promise<User> {
  if (provider.mapProfileToUser) {
    return provider.mapProfileToUser({
      profile,
      tokens,
    });
  }

  const id =
    typeof profile.sub === "string"
      ? profile.sub
      : typeof profile.id === "string"
        ? profile.id
        : typeof profile.preferred_username === "string"
          ? profile.preferred_username
          : "";
  const email =
    typeof profile.email === "string"
      ? profile.email
      : `${provider.id}-${id || "user"}@example.com`;

  return {
    id: id || email,
    email,
  };
}

export function getOAuthCallbackProvider(
  req: Request,
  providers: OAuthProviderInstance[]
) {
  const providerId = getCallbackProviderId(req);
  if (!providerId) return null;
  return providers.find((provider) => provider.id === providerId) ?? null;
}
