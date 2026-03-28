// src/handlers.ts

import { createToken, verifyToken } from "./jwt.js";
import {
  setSessionCookie,
  clearSessionCookie,
  getSessionFromCookie,
} from "./cookie.js";

export function createHandlers(secret: string) {
  return {
    // LOGIN
    async login(req: Request) {
      const { email, password } = await req.json();

      if (email !== "navneet@test.com" || password !== "123456") {
        return new Response("Invalid credentials", { status: 401 });
      }

      const token = createToken(
        {
          user: { id: "1", email },
        },
        secret
      );

      const res = new Response("Logged in");

      res.headers.set("Set-Cookie", setSessionCookie(token));

      return res;
    },

    // SESSION
    async session(req: Request) {
      const cookieHeader = req.headers.get("cookie");
      const token = getSessionFromCookie(cookieHeader);

      const jsonHeaders = {
        "Content-Type": "application/json",
      };

      if (!token) {
        return new Response(JSON.stringify({ session: null }), {
          headers: jsonHeaders,
        });
      }

      const decoded = verifyToken(token, secret);

      if (!decoded) {
        return new Response(JSON.stringify({ session: null }), {
          headers: jsonHeaders,
        });
      }

      return new Response(
        JSON.stringify({
          session: { user: decoded.user },
        }),
        { headers: jsonHeaders }
      );
    },

    // LOGOUT
    async logout() {
      const res = new Response("Logged out");

      res.headers.set("Set-Cookie", clearSessionCookie());

      return res;
    },
  };
}