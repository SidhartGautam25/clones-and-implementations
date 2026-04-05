import { readFile, writeFile } from "node:fs/promises";
import { MiniKeycloakClient, MiniKeycloakConfig, MiniKeycloakRealm, MiniKeycloakUser } from "./types.js";

type RealmImportUser = {
  id?: string;
  username?: string;
  email?: string;
  firstName?: string;
  lastName?: string;
  enabled?: boolean;
  credentials?: Array<{
    type?: string;
    value?: string;
  }>;
};

type RealmImportClient = {
  clientId?: string;
  secret?: string;
  publicClient?: boolean;
  redirectUris?: string[];
  postLogoutRedirectUris?: string[];
  attributes?: Record<string, string>;
  baseUrl?: string;
};

type RealmImport = {
  realm?: string;
  users?: RealmImportUser[];
  clients?: RealmImportClient[];
};

function userToImport(user: MiniKeycloakUser): RealmImportUser {
  return {
    id: user.sub,
    username: user.preferredUsername,
    email: user.email,
    firstName: user.name,
    enabled: user.enabled ?? true,
    credentials: user.password
      ? [
          {
            type: "password",
            value: user.password,
          },
        ]
      : undefined,
  };
}

function clientToImport(client: MiniKeycloakClient): RealmImportClient {
  return {
    clientId: client.clientId,
    secret: client.clientSecret,
    publicClient: client.public,
    redirectUris: client.redirectUris,
    postLogoutRedirectUris: client.postLogoutRedirectUris,
    attributes: {
      "token.endpoint.auth.method": client.tokenEndpointAuthMethod ?? "none",
      "pkce.required": String(client.requirePkce ?? false),
      "nonce.required": String(client.requireNonce ?? false),
      "allowed.scopes": (client.allowedScopes ?? []).join(" "),
      "enabled": String(client.enabled ?? true),
    },
  };
}

function mapUser(user: RealmImportUser): MiniKeycloakUser | null {
  if (user.enabled === false) {
    return null;
  }

  const username = user.username ?? user.email ?? user.id;
  const email = user.email ?? (username ? `${username}@example.com` : null);

  if (!username || !email) {
    return null;
  }

  const password = user.credentials?.find(
    (credential) => credential.type === "password" && credential.value
  )?.value;

  return {
    sub: user.id ?? username,
    email,
    name: [user.firstName, user.lastName].filter(Boolean).join(" ") || username,
    preferredUsername: username,
    password,
    enabled: user.enabled ?? true,
  };
}

function parseTokenEndpointAuthMethod(attributes?: Record<string, string>) {
  const method = attributes?.["token.endpoint.auth.method"];

  if (
    method === "none" ||
    method === "client_secret_post" ||
    method === "client_secret_basic"
  ) {
    return method;
  }

  return undefined;
}

function parseBooleanAttribute(
  attributes: Record<string, string> | undefined,
  key: string
) {
  const value = attributes?.[key];

  if (value === "true") {
    return true;
  }

  if (value === "false") {
    return false;
  }

  return undefined;
}

function parseCsvAttribute(
  attributes: Record<string, string> | undefined,
  key: string
) {
  const value = attributes?.[key];

  if (!value) {
    return undefined;
  }

  const entries = value
    .split(/[,\s]+/)
    .map((entry) => entry.trim())
    .filter(Boolean);

  return entries.length > 0 ? entries : undefined;
}

function mapClient(client: RealmImportClient): MiniKeycloakClient | null {
  if (!client.clientId) {
    return null;
  }

  return {
    clientId: client.clientId,
    clientSecret: client.secret,
    public: client.publicClient ?? !client.secret,
    tokenEndpointAuthMethod:
      parseTokenEndpointAuthMethod(client.attributes) ??
      (client.publicClient ?? !client.secret
        ? "none"
        : "client_secret_post"),
    redirectUris: client.redirectUris,
    postLogoutRedirectUris:
      client.postLogoutRedirectUris ??
      (client.baseUrl ? [client.baseUrl] : undefined),
    requirePkce: parseBooleanAttribute(client.attributes, "pkce.required"),
    requireNonce: parseBooleanAttribute(client.attributes, "nonce.required"),
    allowedScopes: parseCsvAttribute(client.attributes, "allowed.scopes"),
    enabled: parseBooleanAttribute(client.attributes, "enabled") ?? true,
  };
}

export async function loadRealmConfigFromFile(filePath: string) {
  const content = await readFile(filePath, "utf8");
  const parsed = JSON.parse(content) as RealmImport;
  const realmName = parsed.realm ?? "demo";

  const realm: MiniKeycloakRealm = {
    name: realmName,
    users: (parsed.users ?? [])
      .map(mapUser)
      .filter((user): user is MiniKeycloakUser => Boolean(user)),
    clients: (parsed.clients ?? [])
      .map(mapClient)
      .filter((client): client is MiniKeycloakClient => Boolean(client)),
  };

  const config: MiniKeycloakConfig = {
    realm: realmName,
    realms: [realm],
  };

  return { realm, config };
}

export function serializeRealmConfig(realm: MiniKeycloakRealm) {
  const payload: RealmImport = {
    realm: realm.name,
    users: (realm.users ?? []).map(userToImport),
    clients: realm.clients.map(clientToImport),
  };

  return JSON.stringify(payload, null, 2);
}

export async function writeRealmConfigToFile(
  filePath: string,
  realm: MiniKeycloakRealm
) {
  await writeFile(filePath, serializeRealmConfig(realm), "utf8");
}
