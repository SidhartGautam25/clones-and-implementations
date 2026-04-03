import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { AuthAccount, AuthAdapter, User } from "../types.js";

type StoredSession = {
  sessionToken: string;
  userId: string;
  expires: string;
};

type StoredAccount = AuthAccount & {
  userId: string;
};

type AdapterStore = {
  users: Record<string, User>;
  sessions: Record<string, StoredSession>;
  accounts: Record<string, StoredAccount>;
};

export interface FileAdapterConfig {
  filePath: string;
}

const EMPTY_STORE: AdapterStore = {
  users: {},
  sessions: {},
  accounts: {},
};

async function ensureStore(filePath: string) {
  await mkdir(dirname(filePath), { recursive: true });

  try {
    await readFile(filePath, "utf8");
  } catch {
    await writeFile(filePath, JSON.stringify(EMPTY_STORE, null, 2), "utf8");
  }
}

async function readStore(filePath: string) {
  await ensureStore(filePath);
  const content = await readFile(filePath, "utf8");
  return JSON.parse(content) as AdapterStore;
}

async function writeStore(filePath: string, store: AdapterStore) {
  await writeFile(filePath, JSON.stringify(store, null, 2), "utf8");
}

function getAccountKey(provider: string, providerAccountId: string) {
  return `${provider}:${providerAccountId}`;
}

export function FileAdapter(config: FileAdapterConfig): AuthAdapter {
  return {
    async createUser(user) {
      const store = await readStore(config.filePath);
      store.users[user.id] = user;
      await writeStore(config.filePath, store);
      return user;
    },

    async getUserByAccount({ provider, providerAccountId }) {
      const store = await readStore(config.filePath);
      const account = store.accounts[getAccountKey(provider, providerAccountId)];

      if (!account) {
        return null;
      }

      return store.users[account.userId] ?? null;
    },

    async getAccount({ provider, providerAccountId }) {
      const store = await readStore(config.filePath);
      return (
        store.accounts[getAccountKey(provider, providerAccountId)] ?? null
      );
    },

    async updateUser(user) {
      const store = await readStore(config.filePath);
      store.users[user.id] = user;
      await writeStore(config.filePath, store);
      return user;
    },

    async createSession({ sessionToken, user, expires }) {
      const store = await readStore(config.filePath);
      store.users[user.id] = user;
      store.sessions[sessionToken] = {
        sessionToken,
        userId: user.id,
        expires: expires.toISOString(),
      };
      await writeStore(config.filePath, store);

      return {
        sessionToken,
        userId: user.id,
        expires,
      };
    },

    async getSessionAndUser(sessionToken) {
      const store = await readStore(config.filePath);
      const session = store.sessions[sessionToken];

      if (!session) {
        return null;
      }

      const user = store.users[session.userId];

      if (!user) {
        return null;
      }

      return {
        session: {
          ...session,
          expires: new Date(session.expires),
        },
        user,
      };
    },

    async deleteSession(sessionToken) {
      const store = await readStore(config.filePath);
      delete store.sessions[sessionToken];
      await writeStore(config.filePath, store);
    },

    async linkAccount(account) {
      const store = await readStore(config.filePath);
      store.accounts[
        getAccountKey(account.provider, account.providerAccountId)
      ] = account;
      await writeStore(config.filePath, store);
    },

    async updateAccountTokens(account) {
      const store = await readStore(config.filePath);
      const key = getAccountKey(account.provider, account.providerAccountId);
      const existing = store.accounts[key];

      if (!existing) {
        return;
      }

      store.accounts[key] = {
        ...existing,
        ...account,
        userId: existing.userId,
      };

      await writeStore(config.filePath, store);
    },
  };
}
