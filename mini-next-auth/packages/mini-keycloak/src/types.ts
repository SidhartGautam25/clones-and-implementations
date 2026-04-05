export interface MiniKeycloakUser {
  sub: string;
  email: string;
  name: string;
  preferredUsername: string;
  password?: string;
}

export interface MiniKeycloakClient {
  clientId: string;
  clientSecret?: string;
  redirectUris?: string[];
  postLogoutRedirectUris?: string[];
  public?: boolean;
  tokenEndpointAuthMethod?: "none" | "client_secret_post" | "client_secret_basic";
  requirePkce?: boolean;
  requireNonce?: boolean;
  allowedScopes?: string[];
}

export interface MiniKeycloakRealm {
  name: string;
  clients: MiniKeycloakClient[];
  users?: MiniKeycloakUser[];
}

export interface MiniKeycloakConfig {
  issuerPath?: string;
  realm?: string;
  clientId?: string;
  clients?: MiniKeycloakClient[];
  realms?: MiniKeycloakRealm[];
  defaultUser?: MiniKeycloakUser;
  rotateRefreshToken?: boolean;
  persistencePath?: string;
}
