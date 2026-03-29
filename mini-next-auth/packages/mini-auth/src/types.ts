export interface MiniAuthConfig {
  secret: string;
  providers?: Provider[];
  callbacks?: AuthCallbacks;
  pages?: AuthPages;
  session?: SessionConfig;
  adapter?: AuthAdapter;
  getCookieHeader?: () => Awaitable<string | null>;
}

export interface User {
  id: string;
  email: string;
  role?: string;
}

export interface Session {
  user?: User;
  [key: string]: unknown;
}

export interface AuthToken {
  user: User;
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
}

export interface AdapterSession {
  sessionToken: string;
  userId: string;
  expires: Date;
  [key: string]: unknown;
}

export interface AdapterSessionAndUser {
  session: AdapterSession;
  user: User;
}

export interface AuthAdapter {
  createSession(params: {
    sessionToken: string;
    user: User;
    expires: Date;
  }): Awaitable<AdapterSession>;
  getSessionAndUser(
    sessionToken: string
  ): Awaitable<AdapterSessionAndUser | null>;
  deleteSession(sessionToken: string): Awaitable<void>;
}

export type Awaitable<T> = T | Promise<T>;

export type Credentials = Record<string, string>;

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

export type Provider = CredentialsProviderInstance;

export interface JWTCallbackParams {
  token: AuthToken;
  user?: User;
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
