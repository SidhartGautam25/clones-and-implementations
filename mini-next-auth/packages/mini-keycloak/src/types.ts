export interface MiniKeycloakUser {
  sub: string;
  email: string;
  name: string;
  preferredUsername: string;
  password?: string;
  enabled?: boolean;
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
  enabled?: boolean;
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

export type MiniKeycloakAuditEvent = {
  id: string;
  timestamp: number;
  type: string;
  realmName?: string;
  clientId?: string;
  userSub?: string;
  status: "success" | "error" | "info";
  message: string;
};
