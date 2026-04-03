export interface MiniAuthConfig {
  secret: string;
  providers?: Provider[];
  callbacks?: AuthCallbacks;
  pages?: AuthPages;
  session?: SessionConfig;
  adapter?: AuthAdapter;
  getCookieHeader?: () => Awaitable<string | null>;
  getRequestContext?: () => Awaitable<{
    cookieHeader: string | null;
    origin?: string | null;
  }>;
}

export interface User {
  id: string;
  email: string;
  role?: string;
  name?: string;
  image?: string;
}

export interface Session {
  user?: User;
  [key: string]: unknown;
}

export interface AuthToken {
  user: User;
  account?: Account;
  [key: string]: unknown;
}

export interface AuthPages {
  signIn?: string;
  signOut?: string;
  error?: string;
}

export interface SessionConfig {
  strategy?: "jwt" | "database";
  maxAge?: number;
  updateAge?: number;
}

export interface AdapterSession {
  sessionToken: string;
  userId: string;
  expires: Date;
  updatedAt?: Date;
  [key: string]: unknown;
}

export interface AdapterSessionAndUser {
  session: AdapterSession;
  user: User;
}

export interface Account {
  type?: "oauth" | "oidc" | "credentials";
  provider: string;
  providerAccountId: string;
  accessToken: string;
  refreshToken?: string;
  idToken?: string;
  tokenType?: string;
  expiresAt?: number;
  scope?: string;
  redirectUri?: string;
  access_token?: string;
  refresh_token?: string;
  id_token?: string;
  token_type?: string;
  expires_at?: number;
  session_state?: string;
  [key: string]: unknown;
}

export type AuthAccount = Account;

export interface AdapterAccount extends Account {
  userId: string;
}

export interface AuthAdapter {
  createUser?(user: User): Awaitable<User>;
  getUser?(id: string): Awaitable<User | null>;
  getAccount?(params: {
    provider: string;
    providerAccountId: string;
  }): Awaitable<AdapterAccount | null>;
  getAccountsByUserId?(userId: string): Awaitable<AdapterAccount[]>;
  getUserByAccount?(params: {
    provider: string;
    providerAccountId: string;
  }): Awaitable<User | null>;
  updateUser?(user: User): Awaitable<User>;
  deleteUser?(id: string): Awaitable<void>;
  createSession(params: {
    sessionToken: string;
    user: User;
    expires: Date;
  }): Awaitable<AdapterSession>;
  getSessionAndUser(
    sessionToken: string
  ): Awaitable<AdapterSessionAndUser | null>;
  updateSession?(params: {
    sessionToken: string;
    expires: Date;
    updatedAt: Date;
  }): Awaitable<AdapterSession | null>;
  deleteSession(sessionToken: string): Awaitable<void>;
  linkAccount?(account: AdapterAccount): Awaitable<void>;
  unlinkAccount?(params: {
    provider: string;
    providerAccountId: string;
  }): Awaitable<void>;
  updateAccount?(account: AdapterAccount): Awaitable<AdapterAccount>;
  updateAccountTokens?(
    account: Pick<Account, "provider" | "providerAccountId"> &
      Partial<Account>
  ): Awaitable<void>;
}

export type Awaitable<T> = T | Promise<T>;

export type Credentials = Record<string, string>;
export type OAuthCheck = "state" | "pkce" | "nonce";

export interface CredentialsProviderConfig {
  name?: string;
  authorize(credentials: Credentials): Awaitable<User | null>;
}

export interface CredentialsProviderInstance {
  id: "credentials";
  type: "credentials";
  name: string;
  authorize(credentials: Credentials): Awaitable<User | null>;
}

export interface OAuthAuthorizationUrlParams {
  redirectUri: string;
  state?: string;
  nonce?: string;
  codeVerifier?: string;
  codeChallenge?: string;
  codeChallengeMethod?: "S256";
}

export interface OAuthTokens {
  accessToken: string;
  refreshToken?: string;
  idToken?: string;
  tokenType?: string;
  expiresAt?: number;
  scope?: string;
  [key: string]: unknown;
}

export interface OAuthUserProfile {
  sub?: string;
  email?: string;
  name?: string;
  preferred_username?: string;
  [key: string]: unknown;
}

export interface OAuthTokenRequestParams {
  code: string;
  redirectUri: string;
  codeVerifier?: string;
}

export interface OAuthTokenValidationParams {
  tokens: OAuthTokens;
  nonce?: string;
}

export interface OAuthLogoutUrlParams {
  postLogoutRedirectUri?: string;
  idTokenHint?: string;
  state?: string;
  redirectUri?: string;
}

export interface OAuthRevokeTokenParams {
  token: string;
  tokenTypeHint?: "access_token" | "refresh_token";
  redirectUri?: string;
}

export interface OAuthIntrospectionResult {
  active: boolean;
  [key: string]: unknown;
}

export interface OAuthProfileToUserParams {
  profile: OAuthUserProfile;
  tokens: OAuthTokens;
}

export interface OAuthProviderInstance {
  id: string;
  type: "oauth";
  name: string;
  checks: OAuthCheck[];
  createAuthorizationUrl(
    params: OAuthAuthorizationUrlParams
  ): Awaitable<string | URL>;
  exchangeCodeForTokens(
    params: OAuthTokenRequestParams
  ): Awaitable<OAuthTokens>;
  fetchUserProfile(tokens: OAuthTokens): Awaitable<OAuthUserProfile>;
  mapProfileToUser?(params: OAuthProfileToUserParams): Awaitable<User>;
  validateTokens?(params: OAuthTokenValidationParams): Awaitable<void>;
  refreshTokens?(tokens: OAuthTokens): Awaitable<OAuthTokens>;
  createLogoutUrl?(params: OAuthLogoutUrlParams): Awaitable<string | URL>;
  revokeToken?(params: OAuthRevokeTokenParams): Awaitable<void>;
  introspectToken?(
    token: string,
    redirectUri?: string
  ): Awaitable<OAuthIntrospectionResult>;
}

export type Provider = CredentialsProviderInstance | OAuthProviderInstance;

export interface JWTCallbackParams {
  token: AuthToken;
  user?: User;
  account?: Account;
}

export interface SessionCallbackParams {
  session: Session;
  token: AuthToken;
}

export interface AuthorizedCallbackParams {
  auth: Session | null;
  request: Request;
}

export interface SignInCallbackParams {
  user: User;
  credentials: Credentials;
  provider: string;
}

export interface AuthCallbacks {
  jwt?(params: JWTCallbackParams): Awaitable<AuthToken>;
  session?(params: SessionCallbackParams): Awaitable<Session>;
  authorized?(params: AuthorizedCallbackParams): Awaitable<boolean>;
  signIn?(params: SignInCallbackParams): Awaitable<boolean>;
}
