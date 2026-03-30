import {
  OAuthCheck,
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
  authorizationEndpoint: string;
  tokenEndpoint: string;
  userInfoEndpoint: string;
  scope?: string;
  checks?: OAuthCheck[];
  extraParams?: Record<string, string>;
  mapProfileToUser?: (profile: OAuthUserProfile, tokens: OAuthTokens) => User | Promise<User>;
  requireIdToken?: boolean;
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
}

function resolveEndpoint(endpoint: string, redirectUri: string) {
  return new URL(endpoint, redirectUri).toString();
}

export function OIDCProvider(config: OIDCProviderConfig): OAuthProviderInstance {
  return {
    id: config.id,
    type: "oauth",
    name: config.name ?? config.id,
    checks: config.checks ?? ["state", "pkce"],
    async createAuthorizationUrl(params) {
      const url = new URL(
        resolveEndpoint(config.authorizationEndpoint, params.redirectUri)
      );

      url.searchParams.set("client_id", config.clientId);
      url.searchParams.set("redirect_uri", params.redirectUri);
      url.searchParams.set("response_type", "code");
      url.searchParams.set("scope", config.scope ?? "openid profile email");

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
      body.set("client_id", config.clientId);
      body.set("code", params.code);
      body.set("redirect_uri", params.redirectUri);

      if (config.clientSecret) {
        body.set("client_secret", config.clientSecret);
      }

      if (params.codeVerifier) {
        body.set("code_verifier", params.codeVerifier);
      }

      const tokenEndpoint = resolveEndpoint(
        config.tokenEndpoint,
        params.redirectUri
      );

      const res = await fetch(tokenEndpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body,
      });

      if (!res.ok) {
        throw new Error(`Token exchange failed with status ${res.status}`);
      }

      const json = (await res.json()) as Record<string, unknown>;

      return {
        accessToken:
          typeof json.access_token === "string" ? json.access_token : "",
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
      const userInfoEndpoint = resolveEndpoint(
        config.userInfoEndpoint,
        baseRedirectUri
      );
      const res = await fetch(userInfoEndpoint, {
        headers: {
          Authorization: `Bearer ${tokens.accessToken}`,
        },
      });

      if (!res.ok) {
        throw new Error(`Failed to fetch user profile with status ${res.status}`);
      }

      return (await res.json()) as OAuthUserProfile;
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
        issuer: config.issuer
          ? resolveEndpoint(config.issuer, baseRedirectUri)
          : undefined,
        nonce: params.nonce,
        jwksUri: config.jwksUri
          ? resolveEndpoint(config.jwksUri, baseRedirectUri)
          : undefined,
      });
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
    jwksUri: `${issuer}/protocol/openid-connect/certs`,
    authorizationEndpoint: `${issuer}/protocol/openid-connect/auth`,
    tokenEndpoint: `${issuer}/protocol/openid-connect/token`,
    userInfoEndpoint: `${issuer}/protocol/openid-connect/userinfo`,
    scope: config.scope,
    checks: config.checks,
    extraParams: config.extraParams,
    mapProfileToUser: config.mapProfileToUser,
    requireIdToken: config.requireIdToken,
  });
}
