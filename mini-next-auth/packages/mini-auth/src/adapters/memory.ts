import { AuthAccount, AuthAdapter, User } from "../types.js";

type StoredSession = {
  sessionToken: string;
  userId: string;
  expires: Date;
};

type StoredAccount = AuthAccount & {
  userId: string;
};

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

    async getUserByAccount({ provider, providerAccountId }) {
      const account = accounts.get(getAccountKey(provider, providerAccountId));

      if (!account) {
        return null;
      }

      return usersById.get(account.userId) ?? null;
    },

    async updateUser(user) {
      usersById.set(user.id, user);
      return user;
    },

    async createSession({ sessionToken, user, expires }) {
      usersById.set(user.id, user);

      const session: StoredSession = {
        sessionToken,
        userId: user.id,
        expires,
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

    async linkAccount(account) {
      accounts.set(
        getAccountKey(account.provider, account.providerAccountId),
        account
      );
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
