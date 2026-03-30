export interface MiniKeycloakUser {
  sub: string;
  email: string;
  name: string;
  preferredUsername: string;
}

export interface MiniKeycloakConfig {
  issuerPath?: string;
  realm?: string;
  clientId?: string;
  defaultUser?: MiniKeycloakUser;
}
