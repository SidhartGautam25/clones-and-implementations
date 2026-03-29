// src/handlers.ts

import { createToken, verifyToken } from "./jwt.js";
import { AuthCallbacks, AuthToken, Provider, Session } from "./types.js";
import {
  setSessionCookie,
  clearSessionCookie,
  getSessionFromCookie,
} from "./cookie.js";

function getCredentialsProvider(providers: Provider[]) {
  return providers.find((provider) => provider.type === "credentials") ?? null;
}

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

export function createHandlers(
  secret: string,
  providers: Provider[] = [],
  callbacks?: AuthCallbacks
) {
  return {
    // LOGIN
    async login(req: Request) {
      const body = (await req.json()) as Record<string, string>;
      const providerId = body.provider ?? "credentials";
      const provider = getCredentialsProvider(providers);

      if (!provider || provider.id !== providerId) {
        return new Response("Provider not supported", { status: 400 });
      }

      const { provider: _provider, redirectTo: _redirectTo, ...credentials } =
        body;

      const user = await provider.authorize(credentials);

      if (!user) {
        return new Response("Invalid credentials", { status: 401 });
      }

      const defaultToken: AuthToken = {
        user: {
          id: user.id,
          email: user.email,
          role: user.role,
        },
      };

      const tokenPayload = callbacks?.jwt
        ? await callbacks.jwt({
            token: defaultToken,
            user,
          })
        : defaultToken;

      const token = createToken(tokenPayload, secret);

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

      const session = await buildSession(decoded, callbacks);

      return new Response(JSON.stringify({ session }), { headers: jsonHeaders });
    },

    // LOGOUT
    async logout() {
      const res = new Response("Logged out");

      res.headers.set("Set-Cookie", clearSessionCookie());

      return res;
    },
  };
}
