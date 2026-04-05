import { getSessionFromCookie, setSessionCookie } from "../shared/cookie.js";
import { createToken, verifyToken, verifyTokenEdge } from "../shared/jwt.js";
import {
  Account,
  AuthToken,
  MiniAuthConfig,
  OAuthProviderInstance,
  Session,
  SignInCallbackParams,
  User,
} from "../shared/types.js";

function getSessionStrategy(config: MiniAuthConfig) {
  if (config.session?.strategy) {
    return config.session.strategy;
  }

  return config.adapter ? "database" : "jwt";
}

export function getSessionMaxAge(config: MiniAuthConfig) {
  return config.session?.maxAge ?? 86400;
}

export function getSessionUpdateAge(config: MiniAuthConfig) {
  return config.session?.updateAge ?? 3600;
}

export function getAuthPages(config: MiniAuthConfig) {
  return {
    signIn: config.pages?.signIn ?? "/login",
    signOut: config.pages?.signOut ?? config.pages?.signIn ?? "/login",
    error: config.pages?.error ?? config.pages?.signIn ?? "/login",
  };
}

function createSessionToken() {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }

  return `${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

export async function buildToken(
  user: User,
  config: MiniAuthConfig,
  account?: Account
): Promise<AuthToken> {
  const defaultToken: AuthToken = {
    user: {
      id: user.id,
      email: user.email,
      role: user.role,
    },
    account,
  };

  if (!config.callbacks?.jwt) {
    return defaultToken;
  }

  return config.callbacks.jwt({
    token: defaultToken,
    user,
    account,
  });
}

export async function buildSession(
  token: AuthToken,
  config: MiniAuthConfig
): Promise<Session> {
  const defaultSession: Session = { user: token.user };

  if (!config.callbacks?.session) {
    return defaultSession;
  }

  return config.callbacks.session({
    session: defaultSession,
    token,
  });
}

export async function canSignIn(
  params: SignInCallbackParams,
  config: MiniAuthConfig
) {
  if (!config.callbacks?.signIn) {
    return true;
  }

  return config.callbacks.signIn(params);
}

export async function resolveUserFromAccount(
  user: User,
  account: Account | undefined,
  config: MiniAuthConfig
) {
  if (!account || !config.adapter) {
    return user;
  }

  const linkedAccount = await config.adapter.getAccount?.({
    provider: account.provider,
    providerAccountId: account.providerAccountId,
  });

  const linkedUser =
    linkedAccount && config.adapter.getUser
      ? await config.adapter.getUser(linkedAccount.userId)
      : await config.adapter.getUserByAccount?.({
          provider: account.provider,
          providerAccountId: account.providerAccountId,
        });

  if (linkedUser) {
    const mergedUser: User = {
      ...linkedUser,
      email: user.email,
      role: user.role ?? linkedUser.role,
    };

    if (config.adapter.updateUser) {
      return config.adapter.updateUser(mergedUser);
    }

    return mergedUser;
  }

  if (config.adapter.createUser) {
    return config.adapter.createUser(user);
  }

  return user;
}

export async function createSessionForUser(
  user: User,
  config: MiniAuthConfig,
  account?: Account
) {
  const strategy = getSessionStrategy(config);
  const maxAge = getSessionMaxAge(config);

  if (account) {
    const adapterAccount = {
      ...account,
      userId: user.id,
    };

    if (config.adapter?.getAccount && config.adapter.updateAccount) {
      const existingAccount = await config.adapter.getAccount({
        provider: account.provider,
        providerAccountId: account.providerAccountId,
      });

      if (existingAccount) {
        await config.adapter.updateAccount({
          ...existingAccount,
          ...adapterAccount,
        });
      } else if (config.adapter.linkAccount) {
        await config.adapter.linkAccount(adapterAccount);
      }
    } else if (config.adapter?.linkAccount) {
      await config.adapter.linkAccount(adapterAccount);
    }
  }

  if (strategy === "database") {
    if (!config.adapter) {
      throw new Error("Database sessions require an adapter.");
    }

    const sessionToken = createSessionToken();
    const expires = new Date(Date.now() + maxAge * 1000);
    const updatedAt = new Date();

    await config.adapter.createSession({
      sessionToken,
      user,
      expires,
    });

    return setSessionCookie(sessionToken, maxAge);
  }

  const tokenPayload = await buildToken(user, config, account);
  const token = createToken(tokenPayload, config.secret, maxAge);

  return setSessionCookie(token, maxAge);
}

export async function deleteStoredSession(
  cookieHeader: string | null,
  config: MiniAuthConfig
) {
  if (getSessionStrategy(config) !== "database" || !config.adapter) {
    return;
  }

  const sessionToken = getSessionFromCookie(cookieHeader);

  if (!sessionToken) {
    return;
  }

  await config.adapter.deleteSession(sessionToken);
}

export async function resolveSession(
  cookieHeader: string | null,
  config: MiniAuthConfig,
  mode: "server" | "edge" = "server",
  origin?: string
): Promise<Session | null> {
  const state = await resolveSessionState(cookieHeader, config, mode, origin);
  return state.session;
}

export function getOAuthProvider(
  config: MiniAuthConfig,
  providerId: string
): OAuthProviderInstance | null {
  const provider = config.providers?.find((entry) => entry.id === providerId) ?? null;
  return provider && provider.type === "oauth" ? provider : null;
}

async function maybeRefreshAccount(
  token: AuthToken,
  config: MiniAuthConfig,
  origin?: string
): Promise<{ token: AuthToken; refreshed: boolean }> {
  const account = token.account;
  const refreshToken = account?.refreshToken ?? account?.refresh_token;
  const expiresAt =
    account?.expiresAt ??
    (typeof account?.expires_at === "number"
      ? account.expires_at * 1000
      : undefined);

  if (
    !account ||
    !refreshToken ||
    !expiresAt ||
    expiresAt > Date.now()
  ) {
    return { token, refreshed: false };
  }

  const provider = getOAuthProvider(config, account.provider);

  if (!provider?.refreshTokens) {
    return { token, refreshed: false };
  }

  let refreshedTokens;

  try {
    refreshedTokens = await provider.refreshTokens({
      accessToken: account.accessToken,
      refreshToken,
      idToken: account.idToken ?? account.id_token,
      tokenType: account.tokenType ?? account.token_type,
      expiresAt,
      scope: account.scope,
      redirectUri:
        origin && account.provider
          ? `${origin}/api/auth/callback/${account.provider}`
          : account.redirectUri,
    });
  } catch {
    return { token, refreshed: false };
  }

  const refreshedAccount: Account = {
    ...account,
    accessToken: refreshedTokens.accessToken,
    refreshToken: refreshedTokens.refreshToken ?? refreshToken,
    idToken: refreshedTokens.idToken ?? account.idToken ?? account.id_token,
    tokenType:
      refreshedTokens.tokenType ?? account.tokenType ?? account.token_type,
    expiresAt: refreshedTokens.expiresAt ?? expiresAt,
    scope: refreshedTokens.scope ?? account.scope,
    redirectUri:
      typeof refreshedTokens.redirectUri === "string"
        ? refreshedTokens.redirectUri
        : account.redirectUri,
    access_token: refreshedTokens.accessToken,
    refresh_token: refreshedTokens.refreshToken ?? refreshToken,
    id_token: refreshedTokens.idToken ?? account.idToken ?? account.id_token,
    token_type:
      refreshedTokens.tokenType ?? account.tokenType ?? account.token_type,
    expires_at:
      refreshedTokens.expiresAt
        ? Math.floor(refreshedTokens.expiresAt / 1000)
        : account.expires_at,
  };

  if (config.adapter?.updateAccountTokens) {
    await config.adapter.updateAccountTokens(refreshedAccount);
  }

  return {
    token: {
      ...token,
      account: refreshedAccount,
    },
    refreshed: true,
  };
}

function shouldRotateJwtSession(token: AuthToken, config: MiniAuthConfig) {
  const issuedAt =
    typeof token.iat === "number" ? token.iat * 1000 : undefined;

  if (!issuedAt) {
    return false;
  }

  return Date.now() - issuedAt >= getSessionUpdateAge(config) * 1000;
}

async function isExternalAccountActive(
  token: AuthToken,
  config: MiniAuthConfig,
  origin?: string
) {
  const account = token.account;

  if (!account?.accessToken) {
    return true;
  }

  const provider = getOAuthProvider(config, account.provider);

  if (!provider?.introspectToken) {
    return true;
  }

  try {
    const result = await provider.introspectToken(
      account.accessToken,
      origin && account.provider
        ? `${origin}/api/auth/callback/${account.provider}`
        : account.redirectUri
    );

    return result.active;
  } catch {
    return true;
  }
}

async function areUserAccountsActive(
  userId: string,
  config: MiniAuthConfig,
  origin?: string
) {
  const accounts = await config.adapter?.getAccountsByUserId?.(userId);

  if (!accounts?.length) {
    return true;
  }

  for (const account of accounts) {
    const provider = getOAuthProvider(config, account.provider);

    if (!provider?.introspectToken) {
      continue;
    }

    try {
      const result = await provider.introspectToken(
        account.accessToken,
        origin ? `${origin}/api/auth/callback/${account.provider}` : account.redirectUri
      );

      if (!result.active) {
        return false;
      }
    } catch {
      continue;
    }
  }

  return true;
}

export async function resolveSessionState(
  cookieHeader: string | null,
  config: MiniAuthConfig,
  mode: "server" | "edge" = "server",
  origin?: string
): Promise<{
  session: Session | null;
  token: AuthToken | null;
  refreshed: boolean;
  rotated: boolean;
  invalidated: boolean;
  cookieValue: string | null;
}> {
  const value = getSessionFromCookie(cookieHeader);

  if (!value) {
    return {
      session: null,
      token: null,
      refreshed: false,
      rotated: false,
      invalidated: false,
      cookieValue: null,
    };
  }

  if (getSessionStrategy(config) === "database") {
    if (!config.adapter) {
      return {
        session: null,
        token: null,
        refreshed: false,
        rotated: false,
        invalidated: false,
        cookieValue: null,
      };
    }

    const result = await config.adapter.getSessionAndUser(value);

    if (!result) {
      return {
        session: null,
        token: null,
        refreshed: false,
        rotated: false,
        invalidated: true,
        cookieValue: null,
      };
    }

    if (result.session.expires.getTime() <= Date.now()) {
      await config.adapter.deleteSession(value);
      return {
        session: null,
        token: null,
        refreshed: false,
        rotated: false,
        invalidated: true,
        cookieValue: null,
      };
    }

    const accountsActive = await areUserAccountsActive(
      result.user.id,
      config,
      origin
    );

    if (!accountsActive) {
      await config.adapter.deleteSession(value);
      return {
        session: null,
        token: null,
        refreshed: false,
        rotated: false,
        invalidated: true,
        cookieValue: null,
      };
    }

    let rotated = false;
    const updatedAt = result.session.updatedAt ?? result.session.expires;
    const shouldRotate =
      Date.now() - updatedAt.getTime() >= getSessionUpdateAge(config) * 1000;

    if (shouldRotate && config.adapter.updateSession) {
      const expires = new Date(Date.now() + getSessionMaxAge(config) * 1000);
      const nextUpdatedAt = new Date();
      const updatedSession = await config.adapter.updateSession({
        sessionToken: value,
        expires,
        updatedAt: nextUpdatedAt,
      });

      if (updatedSession) {
        result.session = updatedSession;
        rotated = true;
      }
    }

    const token = {
      user: result.user,
      sessionToken: result.session.sessionToken,
      expires: result.session.expires.toISOString(),
    };

    return {
      session: await buildSession(token, config),
      token,
      refreshed: false,
      rotated,
      invalidated: false,
      cookieValue: value,
    };
  }

  const token =
    mode === "edge"
      ? await verifyTokenEdge(value, config.secret)
      : verifyToken(value, config.secret);

  if (!token) {
    return {
      session: null,
      token: null,
      refreshed: false,
      rotated: false,
      invalidated: true,
      cookieValue: null,
    };
  }

  const externalAccountActive = await isExternalAccountActive(
    token,
    config,
    origin
  );

  if (!externalAccountActive) {
    return {
      session: null,
      token: null,
      refreshed: false,
      rotated: false,
      invalidated: true,
      cookieValue: null,
    };
  }

  const refreshedState = await maybeRefreshAccount(token, config, origin);
  const rotated = shouldRotateJwtSession(refreshedState.token, config);

  return {
    session: await buildSession(refreshedState.token, config),
    token: refreshedState.token,
    refreshed: refreshedState.refreshed,
    rotated,
    invalidated: false,
    cookieValue: value,
  };
}
