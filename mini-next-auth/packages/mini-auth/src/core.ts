import { AuthToken, MiniAuthConfig, Session } from "./types.js";
import { verifyToken } from "./jwt.js";
import { getSessionFromCookie } from "./cookie.js";
import { createHandlers } from "./handlers.js";
import { createMiddleware } from "./middleware.js";
import { signIn, signOut } from "./react/useSession.js";

export function MiniAuth(config: MiniAuthConfig) {
  const { secret, providers = [], callbacks } = config;

  async function buildSession(token: AuthToken): Promise<Session> {
    const defaultSession: Session = { user: token.user };

    if (!callbacks?.session) {
      return defaultSession;
    }

    return callbacks.session({
      session: defaultSession,
      token,
    });
  }

  async function auth(
    req?: Request | { headers: Headers }
  ): Promise<Session | null> {
    const cookieHeader = req?.headers.get("cookie") || null;

    const token = getSessionFromCookie(cookieHeader);

    if (!token) return null;

    const decoded = verifyToken(token, secret);
    if (!decoded) return null;

    return buildSession(decoded);
  }

  const handlers = createHandlers(secret, providers, callbacks);
  const middleware = createMiddleware(secret, callbacks);

  return {
    auth,
    handlers,
    middleware,
    signIn,
    signOut,
  };
}
