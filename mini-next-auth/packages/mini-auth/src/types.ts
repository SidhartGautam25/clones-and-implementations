export interface MiniAuthConfig {
  secret: string;
  providers?: Provider[];
  callbacks?: AuthCallbacks;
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

export interface AuthCallbacks {
  jwt?(params: JWTCallbackParams): Awaitable<AuthToken>;
  session?(params: SessionCallbackParams): Awaitable<Session>;
  authorized?(params: AuthorizedCallbackParams): Awaitable<boolean>;
}
