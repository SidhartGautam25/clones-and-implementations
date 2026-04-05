import { NextResponse } from "next/server";
import { MiniAuthConfig } from "../shared/types.js";
import { getAuthPages, resolveSession } from "./session-store.js";

export function createMiddleware(config: MiniAuthConfig) {
  return async function middleware(req: Request) {
    const url = new URL(req.url);
    const pages = getAuthPages(config);

    // Only protect dashboard
    if (!url.pathname.startsWith("/dashboard")) {
      return NextResponse.next();
    }

    const auth = await resolveSession(req.headers.get("cookie"), config, "edge");

    if (config.callbacks?.authorized) {
      const isAuthorized = await config.callbacks.authorized({
        auth,
        request: req,
      });

      if (!isAuthorized) {
        return NextResponse.redirect(new URL(pages.signIn, req.url));
      }

      return NextResponse.next();
    }

    if (!auth?.user) {
      return NextResponse.redirect(new URL(pages.signIn, req.url));
    }

    return NextResponse.next();
  };
}
