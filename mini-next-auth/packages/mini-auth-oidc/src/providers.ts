import {
  OAuthCheck,
  OAuthLogoutUrlParams,
  OAuthProviderInstance,
  OAuthTokenRequestParams,
  OAuthTokenValidationParams,
  OAuthTokens,
  OAuthUserProfile,
  User,
} from "mini-auth";
import { validateIdToken } from "./id-token.js";

export interface OIDCProviderConfig {
  id: string;
  name?: string;
  clientId: string;
  clientSecret?: string;
  issuer?: string;
  jwksUri?: string;
  endSessionEndpoint?: string;
  revocationEndpoint?: string;
  introspectionEndpoint?: string;
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  userInfoEndpoint?: string;
  scope?: string;
  checks?: OAuthCheck[];
  extraParams?: Record<string, string>;
  mapProfileToUser?: (profile: OAuthUserProfile, tokens: OAuthTokens) => User | Promise<User>;
  requireIdToken?: boolean;
  useRevocationEndpoint?: boolean;
  useIntrospectionEndpoint?: boolean;
}

export interface KeycloakProviderConfig {
  issuer: string;
  clientId: string;
  clientSecret?: string;
  realm?: string;
  id?: string;
  name?: string;
  scope?: string;
  checks?: OAuthCheck[];
  extraParams?: Record<string, string>;
  mapProfileToUser?: (profile: OAuthUserProfile, tokens: OAuthTokens) => User | Promise<User>;
  requireIdToken?: boolean;
  useRevocationEndpoint?: boolean;
  useIntrospectionEndpoint?: boolean;
}

function resolveEndpoint(endpoint: string, redirectUri: string) {
  return new URL(endpoint, redirectUri).toString();
}

type OIDCDiscoveryResult = {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  userInfoEndpoint: string;
  jwksUri?: string;
  endSessionEndpoint?: string;
  revocationEndpoint?: string;
  introspectionEndpoint?: string;
  scopesSupported?: string[];
  responseTypesSupported?: string[];
  grantTypesSupported?: string[];
  tokenEndpointAuthMethodsSupported?: string[];
};

const discoveryCache = new Map<string, Promise<OIDCDiscoveryResult>>();

type OAuthErrorPayload = Record<string, unknown>;

function readRequiredString(
  json: Record<string, unknown>,
  key: string,
  fallback?: string
) {
  const value = json[key];

  if (typeof value === "string" && value.length > 0) {
    return value;
  }

  if (fallback) {
    return fallback;
  }

  throw new Error(`OIDC discovery document is missing "${key}".`);
}

function readStringArray(json: Record<string, unknown>, key: string) {
  const value = json[key];

  if (!Array.isArray(value)) {
    return undefined;
  }

  const strings = value.filter((entry): entry is string => typeof entry === "string");
  return strings.length > 0 ? strings : undefined;
}

function normalizeOAuthError(
  action: string,
  status: number,
  payload: OAuthErrorPayload
) {
  const code =
    typeof payload.error === "string" ? payload.error : "server_error";
  const description =
    typeof payload.error_description === "string"
      ? payload.error_description
      : typeof payload.error_summary === "string"
        ? payload.error_summary
        : null;

  return new Error(
    description
      ? `${action} failed: ${code} (${description})`
      : `${action} failed: ${code} (status ${status})`
  );
}

function getPreferredTokenAuthMethod(
  discovery: OIDCDiscoveryResult,
  hasClientSecret: boolean
) {
  const supported = discovery.tokenEndpointAuthMethodsSupported;

  if (!hasClientSecret) {
    return "none";
  }

  if (!supported?.length) {
    return "client_secret_post";
  }

  if (supported.includes("client_secret_basic")) {
    return "client_secret_basic";
  }

  if (supported.includes("client_secret_post")) {
    return "client_secret_post";
  }

  throw new Error(
    "OIDC provider does not advertise a supported client authentication method."
  );
}

function createTokenRequestInit(params: {
  body: URLSearchParams;
  clientId: string;
  clientSecret?: string;
  discovery: OIDCDiscoveryResult;
}) {
  const method = getPreferredTokenAuthMethod(
    params.discovery,
    Boolean(params.clientSecret)
  );
  const headers: Record<string, string> = {
    "Content-Type": "application/x-www-form-urlencoded",
  };

  if (method === "client_secret_basic" && params.clientSecret) {
    const basic = btoa(`${params.clientId}:${params.clientSecret}`);
    headers.Authorization = `Basic ${basic}`;
  } else {
    params.body.set("client_id", params.clientId);

    if (method === "client_secret_post" && params.clientSecret) {
      params.body.set("client_secret", params.clientSecret);
    }
  }

  return {
    method: "POST" as const,
    headers,
    body: params.body,
  };
}

function getRequiredAccessToken(json: OAuthErrorPayload) {
  const accessToken = json.access_token;

  if (typeof accessToken !== "string" || accessToken.length === 0) {
    throw new Error("Token response is missing a valid access_token.");
  }

  return accessToken;
}

function getSubFromJwt(idToken: string) {
  const payload = idToken.split(".")[1];

  if (!payload) {
    return undefined;
  }

  const normalized = payload.replace(/-/g, "+").replace(/_/g, "/");
  const padding = "=".repeat((4 - (normalized.length % 4)) % 4);
  const decoded = JSON.parse(atob(normalized + padding)) as Record<string, unknown>;

  return typeof decoded.sub === "string" ? decoded.sub : undefined;
}

function assertDiscoverySupportsCodeFlow(
  discovery: OIDCDiscoveryResult,
  config: OIDCProviderConfig
) {
  if (
    discovery.responseTypesSupported &&
    !discovery.responseTypesSupported.includes("code")
  ) {
    throw new Error("OIDC provider does not advertise authorization code flow.");
  }

  if (
    discovery.grantTypesSupported &&
    !discovery.grantTypesSupported.includes("authorization_code")
  ) {
    throw new Error(
      "OIDC provider does not advertise the authorization_code grant."
    );
  }

  if (
    config.scope?.includes("offline_access") &&
    discovery.scopesSupported &&
    !discovery.scopesSupported.includes("offline_access")
  ) {
    throw new Error("OIDC provider does not advertise offline_access scope.");
  }

  if (
    config.clientSecret &&
    discovery.tokenEndpointAuthMethodsSupported &&
    !discovery.tokenEndpointAuthMethodsSupported.some((method) =>
      ["client_secret_post", "client_secret_basic"].includes(method)
    )
  ) {
    throw new Error(
      "OIDC provider does not advertise a supported client authentication method."
    );
  }
}

async function discoverConfiguration(config: OIDCProviderConfig, redirectUri: string) {
  if (!config.issuer) {
    if (!config.authorizationEndpoint || !config.tokenEndpoint || !config.userInfoEndpoint) {
      throw new Error("OIDC provider requires either issuer discovery or explicit endpoints.");
    }

    return {
      issuer: "",
      authorizationEndpoint: resolveEndpoint(
        config.authorizationEndpoint,
        redirectUri
      ),
      tokenEndpoint: resolveEndpoint(config.tokenEndpoint, redirectUri),
      userInfoEndpoint: resolveEndpoint(config.userInfoEndpoint, redirectUri),
      jwksUri: config.jwksUri
        ? resolveEndpoint(config.jwksUri, redirectUri)
        : undefined,
      endSessionEndpoint: config.endSessionEndpoint
        ? resolveEndpoint(config.endSessionEndpoint, redirectUri)
        : undefined,
      revocationEndpoint: config.revocationEndpoint
        ? resolveEndpoint(config.revocationEndpoint, redirectUri)
        : undefined,
      introspectionEndpoint: config.introspectionEndpoint
        ? resolveEndpoint(config.introspectionEndpoint, redirectUri)
        : undefined,
    };
  }

  const issuer = resolveEndpoint(config.issuer, redirectUri).replace(/\/$/, "");
  const cached = discoveryCache.get(issuer);

  if (cached) {
    return cached;
  }

  const promise = fetch(`${issuer}/.well-known/openid-configuration`)
    .then(async (res) => {
      if (!res.ok) {
        throw new Error(`OIDC discovery failed with status ${res.status}`);
      }

      const json = (await res.json()) as Record<string, unknown>;

      return {
        issuer: readRequiredString(json, "issuer", issuer),
        authorizationEndpoint: readRequiredString(
          json,
          "authorization_endpoint"
        ),
        tokenEndpoint: readRequiredString(json, "token_endpoint"),
        userInfoEndpoint: readRequiredString(json, "userinfo_endpoint"),
        jwksUri:
          typeof json.jwks_uri === "string" ? json.jwks_uri : undefined,
        endSessionEndpoint:
          typeof json.end_session_endpoint === "string"
            ? json.end_session_endpoint
            : undefined,
        revocationEndpoint:
          typeof json.revocation_endpoint === "string"
            ? json.revocation_endpoint
            : undefined,
        introspectionEndpoint:
          typeof json.introspection_endpoint === "string"
            ? json.introspection_endpoint
            : undefined,
        scopesSupported: readStringArray(json, "scopes_supported"),
        responseTypesSupported: readStringArray(
          json,
          "response_types_supported"
        ),
        grantTypesSupported: readStringArray(json, "grant_types_supported"),
        tokenEndpointAuthMethodsSupported: readStringArray(
          json,
          "token_endpoint_auth_methods_supported"
        ),
      };
    })
    .catch((error) => {
      discoveryCache.delete(issuer);
      throw error;
    });

  discoveryCache.set(issuer, promise);
  return promise;
}

export function OIDCProvider(config: OIDCProviderConfig): OAuthProviderInstance {
  return {
    id: config.id,
    type: "oauth",
    name: config.name ?? config.id,
    checks: config.checks ?? ["state", "pkce"],
    async createAuthorizationUrl(params) {
      const discovered = await discoverConfiguration(config, params.redirectUri);
      assertDiscoverySupportsCodeFlow(discovered, config);
      const url = new URL(discovered.authorizationEndpoint);

      url.searchParams.set("client_id", config.clientId);
      url.searchParams.set("redirect_uri", params.redirectUri);
      url.searchParams.set("response_type", "code");
      url.searchParams.set(
        "scope",
        config.scope ?? "openid profile email offline_access"
      );

      if (params.state) {
        url.searchParams.set("state", params.state);
      }

      if (params.nonce) {
        url.searchParams.set("nonce", params.nonce);
      }

      if (params.codeChallenge) {
        url.searchParams.set("code_challenge", params.codeChallenge);
      }

      if (params.codeChallengeMethod) {
        url.searchParams.set(
          "code_challenge_method",
          params.codeChallengeMethod
        );
      }

      for (const [key, value] of Object.entries(config.extraParams ?? {})) {
        url.searchParams.set(key, value);
      }

      return url;
    },
    async exchangeCodeForTokens(params: OAuthTokenRequestParams) {
      const body = new URLSearchParams();
      body.set("grant_type", "authorization_code");
      body.set("code", params.code);
      body.set("redirect_uri", params.redirectUri);

      if (params.codeVerifier) {
        body.set("code_verifier", params.codeVerifier);
      }

      const discovered = await discoverConfiguration(config, params.redirectUri);
      const tokenEndpoint = resolveEndpoint(
        discovered.tokenEndpoint,
        params.redirectUri
      );

      const res = await fetch(tokenEndpoint, {
        ...createTokenRequestInit({
          body,
          clientId: config.clientId,
          clientSecret: config.clientSecret,
          discovery: discovered,
        }),
      });

      if (!res.ok) {
        const payload = (await res.json().catch(() => ({}))) as Record<
          string,
          unknown
        >;
        throw normalizeOAuthError("Token exchange", res.status, payload);
      }

      const json = (await res.json()) as Record<string, unknown>;

      return {
        accessToken: getRequiredAccessToken(json),
        refreshToken:
          typeof json.refresh_token === "string" ? json.refresh_token : undefined,
        idToken: typeof json.id_token === "string" ? json.id_token : undefined,
        tokenType:
          typeof json.token_type === "string" ? json.token_type : undefined,
        expiresAt:
          typeof json.expires_in === "number"
            ? Date.now() + json.expires_in * 1000
            : undefined,
        scope: typeof json.scope === "string" ? json.scope : undefined,
        redirectUri: params.redirectUri,
        raw: json,
      };
    },
    async fetchUserProfile(tokens: OAuthTokens) {
      const baseRedirectUri =
        typeof tokens.redirectUri === "string"
          ? tokens.redirectUri
          : "http://localhost";
      const discovered = await discoverConfiguration(config, baseRedirectUri);
      const userInfoEndpoint = resolveEndpoint(
        discovered.userInfoEndpoint,
        baseRedirectUri
      );
      const res = await fetch(userInfoEndpoint, {
        headers: {
          Authorization: `Bearer ${tokens.accessToken}`,
        },
      });

      if (!res.ok) {
        const payload = (await res.json().catch(() => ({}))) as Record<
          string,
          unknown
        >;
        throw normalizeOAuthError("User info request", res.status, payload);
      }

      const profile = (await res.json()) as OAuthUserProfile;
      const subjectFromProfile =
        typeof profile.sub === "string" ? profile.sub : undefined;
      const subjectFromToken =
        typeof tokens.idToken === "string" ? getSubFromJwt(tokens.idToken) : undefined;

      if (
        subjectFromProfile &&
        subjectFromToken &&
        subjectFromProfile !== subjectFromToken
      ) {
        throw new Error("User info subject does not match ID token subject.");
      }

      return profile;
    },
    async validateTokens(params: OAuthTokenValidationParams) {
      if (!config.requireIdToken && !params.tokens.idToken) {
        return;
      }

      if (!params.tokens.idToken) {
        throw new Error("Missing ID token");
      }

      const baseRedirectUri =
        typeof params.tokens.redirectUri === "string"
          ? params.tokens.redirectUri
          : "http://localhost";

      await validateIdToken({
        idToken: params.tokens.idToken,
        clientId: config.clientId,
        issuer: (await discoverConfiguration(config, baseRedirectUri)).issuer,
        nonce: params.nonce,
        jwksUri: (await discoverConfiguration(config, baseRedirectUri)).jwksUri,
      });
    },
    async refreshTokens(tokens: OAuthTokens) {
      if (!tokens.refreshToken) {
        throw new Error("Missing refresh token");
      }

      const baseRedirectUri =
        typeof tokens.redirectUri === "string"
          ? tokens.redirectUri
          : "http://localhost";
      const discovered = await discoverConfiguration(config, baseRedirectUri);
      if (
        discovered.grantTypesSupported &&
        !discovered.grantTypesSupported.includes("refresh_token")
      ) {
        throw new Error("OIDC provider does not advertise refresh_token grant.");
      }
      const body = new URLSearchParams();
      body.set("grant_type", "refresh_token");
      body.set("refresh_token", tokens.refreshToken);

      const res = await fetch(discovered.tokenEndpoint, {
        ...createTokenRequestInit({
          body,
          clientId: config.clientId,
          clientSecret: config.clientSecret,
          discovery: discovered,
        }),
      });

      if (!res.ok) {
        const payload = (await res.json().catch(() => ({}))) as Record<
          string,
          unknown
        >;
        throw normalizeOAuthError("Token refresh", res.status, payload);
      }

      const json = (await res.json()) as Record<string, unknown>;

      return {
        accessToken:
          typeof json.access_token === "string"
            ? json.access_token
            : getRequiredAccessToken({
                ...json,
                access_token: tokens.accessToken,
              }),
        refreshToken:
          typeof json.refresh_token === "string"
            ? json.refresh_token
            : tokens.refreshToken,
        idToken:
          typeof json.id_token === "string" ? json.id_token : tokens.idToken,
        tokenType:
          typeof json.token_type === "string"
            ? json.token_type
            : tokens.tokenType,
        expiresAt:
          typeof json.expires_in === "number"
            ? Date.now() + json.expires_in * 1000
            : tokens.expiresAt,
        scope:
          typeof json.scope === "string" ? json.scope : tokens.scope,
        redirectUri: baseRedirectUri,
        raw: json,
      };
    },
    async createLogoutUrl(params: OAuthLogoutUrlParams) {
      const baseRedirectUri =
        params.redirectUri ??
        params.postLogoutRedirectUri ??
        "http://localhost";
      const discovered = await discoverConfiguration(config, baseRedirectUri);

      if (!discovered.endSessionEndpoint) {
        throw new Error("OIDC provider does not expose an end_session_endpoint");
      }

      const url = new URL(discovered.endSessionEndpoint);

      if (params.idTokenHint) {
        url.searchParams.set("id_token_hint", params.idTokenHint);
      }

      if (params.postLogoutRedirectUri) {
        url.searchParams.set(
          "post_logout_redirect_uri",
          resolveEndpoint(params.postLogoutRedirectUri, baseRedirectUri)
        );
      }

      if (params.state) {
        url.searchParams.set("state", params.state);
      }

      url.searchParams.set("client_id", config.clientId);

      return url;
    },
    async revokeToken(params) {
      if (!config.useRevocationEndpoint) {
        return;
      }

      const baseRedirectUri = params.redirectUri ?? "http://localhost";
      const discovered = await discoverConfiguration(config, baseRedirectUri);

      if (!discovered.revocationEndpoint) {
        return;
      }

      const body = new URLSearchParams();
      body.set("token", params.token);

      if (params.tokenTypeHint) {
        body.set("token_type_hint", params.tokenTypeHint);
      }

      await fetch(discovered.revocationEndpoint, {
        ...createTokenRequestInit({
          body,
          clientId: config.clientId,
          clientSecret: config.clientSecret,
          discovery: discovered,
        }),
      });
    },
    async introspectToken(token, redirectUri) {
      if (!config.useIntrospectionEndpoint) {
        return { active: true };
      }

      const baseRedirectUri = redirectUri ?? "http://localhost";
      const discovered = await discoverConfiguration(config, baseRedirectUri);

      if (!discovered.introspectionEndpoint) {
        return { active: true };
      }

      const body = new URLSearchParams();
      body.set("token", token);

      const res = await fetch(discovered.introspectionEndpoint, {
        ...createTokenRequestInit({
          body,
          clientId: config.clientId,
          clientSecret: config.clientSecret,
          discovery: discovered,
        }),
      });

      if (!res.ok) {
        const payload = (await res.json().catch(() => ({}))) as Record<
          string,
          unknown
        >;
        throw normalizeOAuthError("Token introspection", res.status, payload);
      }

      return (await res.json()) as { active: boolean; [key: string]: unknown };
    },
    async mapProfileToUser(params) {
      if (config.mapProfileToUser) {
        return config.mapProfileToUser(params.profile, params.tokens);
      }

      return {
        id:
          typeof params.profile.sub === "string"
            ? params.profile.sub
            : params.profile.email ?? "oidc-user",
        email: params.profile.email ?? "oidc-user@example.com",
        role:
          typeof params.profile.role === "string"
            ? params.profile.role
            : undefined,
      };
    },
  };
}

export function KeycloakProvider(
  config: KeycloakProviderConfig
): OAuthProviderInstance {
  const issuer = config.realm
    ? `${config.issuer.replace(/\/$/, "")}/realms/${config.realm}`
    : config.issuer.replace(/\/$/, "");

  return OIDCProvider({
    id: config.id ?? "keycloak",
    name: config.name ?? "Keycloak",
    clientId: config.clientId,
    clientSecret: config.clientSecret,
    issuer,
    scope: config.scope,
    checks: config.checks,
    extraParams: config.extraParams,
    mapProfileToUser: config.mapProfileToUser,
    requireIdToken: config.requireIdToken,
    useRevocationEndpoint: config.useRevocationEndpoint,
    useIntrospectionEndpoint: config.useIntrospectionEndpoint,
  });
}
