import { AdapterAccount, AuthAdapter, User } from "../shared/types.js";

type StoredSession = {
  sessionToken: string;
  userId: string;
  expires: Date;
  updatedAt?: Date;
};

type StoredAccount = AdapterAccount;

export function MemoryAdapter(): AuthAdapter {
  const usersById = new Map<string, User>();
  const sessions = new Map<string, StoredSession>();
  const accounts = new Map<string, StoredAccount>();

  function getAccountKey(provider: string, providerAccountId: string) {
    return `${provider}:${providerAccountId}`;
  }

  return {
    async createUser(user) {
      usersById.set(user.id, user);
      return user;
    },

    async getUser(id) {
      return usersById.get(id) ?? null;
    },

    async getUserByAccount({ provider, providerAccountId }) {
      const account = accounts.get(getAccountKey(provider, providerAccountId));

      if (!account) {
        return null;
      }

      return usersById.get(account.userId) ?? null;
    },

    async getAccount({ provider, providerAccountId }) {
      return accounts.get(getAccountKey(provider, providerAccountId)) ?? null;
    },

    async getAccountsByUserId(userId) {
      return [...accounts.values()].filter((account) => account.userId === userId);
    },

    async updateUser(user) {
      usersById.set(user.id, user);
      return user;
    },

    async deleteUser(id) {
      usersById.delete(id);

      for (const [key, account] of accounts.entries()) {
        if (account.userId === id) {
          accounts.delete(key);
        }
      }

      for (const [key, session] of sessions.entries()) {
        if (session.userId === id) {
          sessions.delete(key);
        }
      }
    },

    async createSession({ sessionToken, user, expires }) {
      usersById.set(user.id, user);
      const updatedAt = new Date();

      const session: StoredSession = {
        sessionToken,
        userId: user.id,
        expires,
        updatedAt,
      };

      sessions.set(sessionToken, session);
      return session;
    },

    async getSessionAndUser(sessionToken) {
      const session = sessions.get(sessionToken);

      if (!session) {
        return null;
      }

      const user = usersById.get(session.userId);

      if (!user) {
        return null;
      }

      return {
        session,
        user,
      };
    },

    async deleteSession(sessionToken) {
      sessions.delete(sessionToken);
    },

    async updateSession({ sessionToken, expires, updatedAt }) {
      const session = sessions.get(sessionToken);

      if (!session) {
        return null;
      }

      const nextSession = {
        ...session,
        expires,
        updatedAt,
      };

      sessions.set(sessionToken, nextSession);
      return nextSession;
    },

    async linkAccount(account) {
      accounts.set(
        getAccountKey(account.provider, account.providerAccountId),
        account
      );
    },

    async unlinkAccount({ provider, providerAccountId }) {
      accounts.delete(getAccountKey(provider, providerAccountId));
    },

    async updateAccount(account) {
      accounts.set(
        getAccountKey(account.provider, account.providerAccountId),
        account
      );
      return account;
    },

    async updateAccountTokens(account) {
      const key = getAccountKey(account.provider, account.providerAccountId);
      const existing = accounts.get(key);

      if (!existing) {
        return;
      }

      accounts.set(key, {
        ...existing,
        ...account,
        userId: existing.userId,
      });
    },
  };
}
