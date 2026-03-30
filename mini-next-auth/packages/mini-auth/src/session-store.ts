import { getSessionFromCookie, setSessionCookie } from "./cookie.js";
import { createToken, verifyToken, verifyTokenEdge } from "./jwt.js";
import {
  AuthAccount,
  AuthToken,
  MiniAuthConfig,
  OAuthProviderInstance,
  Session,
  SignInCallbackParams,
  User,
} from "./types.js";

function getSessionStrategy(config: MiniAuthConfig) {
  if (config.session?.strategy) {
    return config.session.strategy;
  }

  return config.adapter ? "database" : "jwt";
}

export function getSessionMaxAge(config: MiniAuthConfig) {
  return config.session?.maxAge ?? 86400;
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
  account?: AuthAccount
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
  account: AuthAccount | undefined,
  config: MiniAuthConfig
) {
  if (!account || !config.adapter) {
    return user;
  }

  const linkedUser = await config.adapter.getUserByAccount?.({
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
  account?: AuthAccount
) {
  const strategy = getSessionStrategy(config);
  const maxAge = getSessionMaxAge(config);

  if (account && config.adapter?.linkAccount) {
    await config.adapter.linkAccount({
      ...account,
      userId: user.id,
    });
  }

  if (strategy === "database") {
    if (!config.adapter) {
      throw new Error("Database sessions require an adapter.");
    }

    const sessionToken = createSessionToken();
    const expires = new Date(Date.now() + maxAge * 1000);

    await config.adapter.createSession({
      sessionToken,
      user,
      expires,
    });

    return setSessionCookie(sessionToken, maxAge);
  }

  const tokenPayload = await buildToken(user, config, account);
  const token = createToken(tokenPayload, config.secret);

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
  mode: "server" | "edge" = "server"
): Promise<Session | null> {
  const state = await resolveSessionState(cookieHeader, config, mode);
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
  config: MiniAuthConfig
): Promise<{ token: AuthToken; refreshed: boolean }> {
  const account = token.account;

  if (
    !account ||
    !account.refreshToken ||
    !account.expiresAt ||
    account.expiresAt > Date.now()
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
      refreshToken: account.refreshToken,
      idToken: account.idToken,
      tokenType: account.tokenType,
      expiresAt: account.expiresAt,
      scope: account.scope,
      redirectUri: account.redirectUri,
    });
  } catch {
    return { token, refreshed: false };
  }

  const refreshedAccount: AuthAccount = {
    ...account,
    accessToken: refreshedTokens.accessToken,
    refreshToken: refreshedTokens.refreshToken ?? account.refreshToken,
    idToken: refreshedTokens.idToken ?? account.idToken,
    tokenType: refreshedTokens.tokenType ?? account.tokenType,
    expiresAt: refreshedTokens.expiresAt ?? account.expiresAt,
    scope: refreshedTokens.scope ?? account.scope,
    redirectUri:
      typeof refreshedTokens.redirectUri === "string"
        ? refreshedTokens.redirectUri
        : account.redirectUri,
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

export async function resolveSessionState(
  cookieHeader: string | null,
  config: MiniAuthConfig,
  mode: "server" | "edge" = "server"
): Promise<{ session: Session | null; token: AuthToken | null; refreshed: boolean }> {
  const value = getSessionFromCookie(cookieHeader);

  if (!value) {
    return { session: null, token: null, refreshed: false };
  }

  if (getSessionStrategy(config) === "database") {
    if (!config.adapter) {
      return { session: null, token: null, refreshed: false };
    }

    const result = await config.adapter.getSessionAndUser(value);

    if (!result) {
      return { session: null, token: null, refreshed: false };
    }

    if (result.session.expires.getTime() <= Date.now()) {
      await config.adapter.deleteSession(value);
      return { session: null, token: null, refreshed: false };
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
    };
  }

  const token =
    mode === "edge"
      ? await verifyTokenEdge(value, config.secret)
      : verifyToken(value, config.secret);

  if (!token) {
    return { session: null, token: null, refreshed: false };
  }

  const refreshedState = await maybeRefreshAccount(token, config);

  return {
    session: await buildSession(refreshedState.token, config),
    token: refreshedState.token,
    refreshed: refreshedState.refreshed,
  };
}
