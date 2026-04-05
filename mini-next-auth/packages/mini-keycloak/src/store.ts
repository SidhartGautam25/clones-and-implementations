import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import {
  MiniKeycloakAuditEvent,
  MiniKeycloakConfig,
  MiniKeycloakRealm,
  MiniKeycloakUser,
} from "./types.js";

export type AuthorizationRecord = {
  clientId: string;
  redirectUri: string;
  scope: string;
  realmName: string;
  userSub: string;
  expiresAt: number;
  authTime: number;
  sessionState: string;
  nonce?: string;
  codeChallenge?: string;
  codeChallengeMethod?: string;
};

export type TokenRecord = {
  userSub: string;
  realmName: string;
  clientId: string;
  scope: string;
  expiresAt: number;
  sessionState: string;
};

export type RefreshTokenRecord = {
  userSub: string;
  realmName: string;
  clientId: string;
  authTime: number;
  sessionState: string;
  nonce?: string;
  scope: string;
};

type MiniKeycloakStore = {
  realms: MiniKeycloakRealm[];
  authorizationCodes: Record<string, AuthorizationRecord>;
  accessTokens: Record<string, TokenRecord>;
  refreshTokens: Record<string, RefreshTokenRecord>;
  auditEvents: MiniKeycloakAuditEvent[];
};

function defaultUser(config: MiniKeycloakConfig): MiniKeycloakUser {
  return (
    config.defaultUser ?? {
      sub: "mini-keycloak-user",
      email: "keycloak-demo@test.com",
      name: "Keycloak Demo User",
      preferredUsername: "keycloak-demo",
    }
  );
}

function buildInitialRealms(config: MiniKeycloakConfig) {
  if (config.realms?.length) {
    return config.realms.map((realm) => ({
      ...realm,
      users: realm.users?.length ? realm.users : [defaultUser(config)],
    }));
  }

  return [
    {
      name: config.realm ?? "demo",
      clients: config.clients?.length
        ? config.clients
        : [
            {
              clientId: config.clientId ?? "mini-auth-demo-client",
              public: true,
            },
          ],
      users: [defaultUser(config)],
    },
  ];
}

function createInitialStore(config: MiniKeycloakConfig): MiniKeycloakStore {
  return {
    realms: buildInitialRealms(config),
    authorizationCodes: {},
    accessTokens: {},
    refreshTokens: {},
    auditEvents: [],
  };
}

async function ensureStore(filePath: string, config: MiniKeycloakConfig) {
  await mkdir(dirname(filePath), { recursive: true });

  try {
    await readFile(filePath, "utf8");
  } catch {
    await writeFile(
      filePath,
      JSON.stringify(createInitialStore(config), null, 2),
      "utf8"
    );
  }
}

export function createMiniKeycloakStore(config: MiniKeycloakConfig) {
  if (!config.persistencePath) {
    let memoryStore = createInitialStore(config);

    return {
      async read() {
        return memoryStore;
      },
      async write(store: MiniKeycloakStore) {
        memoryStore = store;
      },
    };
  }

  return {
    async read() {
      await ensureStore(config.persistencePath!, config);
      const content = await readFile(config.persistencePath!, "utf8");
      const parsed = JSON.parse(content) as Partial<MiniKeycloakStore>;
      return {
        realms: parsed.realms ?? buildInitialRealms(config),
        authorizationCodes: parsed.authorizationCodes ?? {},
        accessTokens: parsed.accessTokens ?? {},
        refreshTokens: parsed.refreshTokens ?? {},
        auditEvents: parsed.auditEvents ?? [],
      } satisfies MiniKeycloakStore;
    },
    async write(store: MiniKeycloakStore) {
      await writeFile(
        config.persistencePath!,
        JSON.stringify(store, null, 2),
        "utf8"
      );
    },
  };
}

export type MiniKeycloakStoreAccess = ReturnType<typeof createMiniKeycloakStore>;
