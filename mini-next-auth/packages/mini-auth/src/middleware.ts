import { NextResponse } from "next/server";
import { getSessionFromCookie } from "./cookie.js";

export function createMiddleware(_secret: string) {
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

    return NextResponse.next();
  };
}
