import { NextResponse } from "next/server";
import { getSessionFromCookie } from "./cookie.js";
import { verifyTokenEdge } from "./jwt.js";

export function createMiddleware(secret: string) {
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

    return NextResponse.next();
  };
}
