import { MiniAuthConfig, Session } from "./types.js";
import { verifyToken } from "./jwt.js";
import { getSessionFromCookie } from "./cookie.js";
import { createHandlers } from "./handlers.js";
import { createMiddleware } from "./middleware.js";
import { signIn, signOut } from "./react/useSession.js";

export function MiniAuth(config: MiniAuthConfig) {
  const { secret, providers = [] } = config;

  async function auth(
    req?: Request | { headers: Headers }
  ): Promise<Session | null> {
    const cookieHeader = req?.headers.get("cookie") || null;

    const token = getSessionFromCookie(cookieHeader);

    if (!token) return null;

    const decoded = verifyToken(token, secret);
    if (!decoded) return null;

    return { user: decoded.user };
  }

  // 🔥 THIS is the missing piece
  const handlers = createHandlers(secret, providers);
  const middleware = createMiddleware(secret);

  return {
    auth,
    handlers,
    middleware,
    signIn,
    signOut,
  };
}
