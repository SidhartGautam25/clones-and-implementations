import { MiniAuthConfig } from "../shared/types.js";
import { createHandlers } from "./handlers.js";
import { createMiddleware } from "./middleware.js";
import { createClientHelpers } from "../client/client-helpers.js";
import { resolveSession } from "./session-store.js";

export function MiniAuth(config: MiniAuthConfig) {
  const { providers = [] } = config;
  const clientHelpers = createClientHelpers(config.pages);

  async function auth(req?: Request | { headers: Headers }) {
    const requestContext = config.getRequestContext
      ? await config.getRequestContext()
      : null;
    const cookieHeader =
      req?.headers.get("cookie") ||
      requestContext?.cookieHeader ||
      (config.getCookieHeader ? await config.getCookieHeader() : null);
    const origin =
      req instanceof Request
        ? new URL(req.url).origin
        : requestContext?.origin ?? null;

    return resolveSession(cookieHeader, config, "server", origin ?? undefined);
  }

  const handlers = createHandlers(config, providers);
  const middleware = createMiddleware(config);

  return {
    auth,
    handlers,
    middleware,
    signIn: clientHelpers.signIn,
    signOut: clientHelpers.signOut,
  };
}
