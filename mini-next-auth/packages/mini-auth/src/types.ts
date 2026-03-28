export interface MiniAuthConfig {
  secret: string;
  providers?: Provider[];
}

export interface User {
  id: string;
  email: string;
  role?: string;
}

export interface Session {
  user?: User;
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
