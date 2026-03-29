import { MiniAuthConfig } from "./types.js";
import { createHandlers } from "./handlers.js";
import { createMiddleware } from "./middleware.js";
import { createClientHelpers } from "./react/client-helpers.js";
import { resolveSession } from "./session-store.js";

export function MiniAuth(config: MiniAuthConfig) {
  const { providers = [] } = config;
  const clientHelpers = createClientHelpers(config.pages);

  async function auth(req?: Request | { headers: Headers }) {
    const cookieHeader =
      req?.headers.get("cookie") ||
      (config.getCookieHeader ? await config.getCookieHeader() : null);
    return resolveSession(cookieHeader, config, "server");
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
