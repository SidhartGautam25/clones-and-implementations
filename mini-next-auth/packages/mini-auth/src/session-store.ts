import { getSessionFromCookie, setSessionCookie } from "./cookie.js";
import { createToken, verifyToken, verifyTokenEdge } from "./jwt.js";
import {
  AuthToken,
  MiniAuthConfig,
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
  config: MiniAuthConfig
): Promise<AuthToken> {
  const defaultToken: AuthToken = {
    user: {
      id: user.id,
      email: user.email,
      role: user.role,
    },
  };

  if (!config.callbacks?.jwt) {
    return defaultToken;
  }

  return config.callbacks.jwt({
    token: defaultToken,
    user,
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

export async function createSessionForUser(
  user: User,
  config: MiniAuthConfig
) {
  const strategy = getSessionStrategy(config);
  const maxAge = getSessionMaxAge(config);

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

  const tokenPayload = await buildToken(user, config);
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
  const value = getSessionFromCookie(cookieHeader);

  if (!value) {
    return null;
  }

  if (getSessionStrategy(config) === "database") {
    if (!config.adapter) {
      return null;
    }

    const result = await config.adapter.getSessionAndUser(value);

    if (!result) {
      return null;
    }

    if (result.session.expires.getTime() <= Date.now()) {
      await config.adapter.deleteSession(value);
      return null;
    }

    return buildSession(
      {
        user: result.user,
        sessionToken: result.session.sessionToken,
        expires: result.session.expires.toISOString(),
      },
      config
    );
  }

  const token =
    mode === "edge"
      ? await verifyTokenEdge(value, config.secret)
      : verifyToken(value, config.secret);

  if (!token) {
    return null;
  }

  return buildSession(token, config);
}
