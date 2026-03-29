import { NextResponse } from "next/server";
import { getSessionFromCookie } from "./cookie.js";
import { verifyTokenEdge } from "./jwt.js";
import { AuthCallbacks, AuthToken, Session } from "./types.js";

async function buildSession(
  token: AuthToken,
  callbacks?: AuthCallbacks
): Promise<Session> {
  const defaultSession: Session = { user: token.user };

  if (!callbacks?.session) {
    return defaultSession;
  }

  return callbacks.session({
    session: defaultSession,
    token,
  });
}

export function createMiddleware(secret: string, callbacks?: AuthCallbacks) {
  return async function middleware(req: Request) {
    const url = new URL(req.url);

    // Only protect dashboard
    if (!url.pathname.startsWith("/dashboard")) {
      return NextResponse.next();
    }

    const cookieHeader = req.headers.get("cookie");
    const token = getSessionFromCookie(cookieHeader);

    if (!token) {
      return NextResponse.redirect(new URL("/login", req.url));
    }

    const session = await verifyTokenEdge(token, secret);

    if (!session) {
      return NextResponse.redirect(new URL("/login", req.url));
    }

    const auth = await buildSession(session, callbacks);

    if (callbacks?.authorized) {
      const isAuthorized = await callbacks.authorized({
        auth,
        request: req,
      });

      if (!isAuthorized) {
        return NextResponse.redirect(new URL("/login", req.url));
      }
    }

    return NextResponse.next();
  };
}
