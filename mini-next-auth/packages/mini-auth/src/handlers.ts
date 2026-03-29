// src/handlers.ts

import { clearSessionCookie } from "./cookie.js";
import { MiniAuthConfig, Provider } from "./types.js";
import {
  canSignIn,
  createSessionForUser,
  deleteStoredSession,
  getAuthPages,
  resolveSession,
} from "./session-store.js";

function getCredentialsProvider(providers: Provider[]) {
  return providers.find((provider) => provider.type === "credentials") ?? null;
}

export function createHandlers(
  config: MiniAuthConfig,
  providers: Provider[] = []
) {
  const pages = getAuthPages(config);

  function getAction(req: Request) {
    const { pathname } = new URL(req.url);
    const segments = pathname.split("/").filter(Boolean);
    return segments.at(-1) ?? null;
  }

  async function handleSignIn(req: Request) {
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

    const isAllowed = await canSignIn(
      {
        user,
        credentials,
        provider: providerId,
      },
      config
    );

    if (!isAllowed) {
      return new Response("Access denied", { status: 403 });
    }

    const sessionCookie = await createSessionForUser(user, config);
    const res = new Response("Logged in");

    res.headers.set("Set-Cookie", sessionCookie);

    return res;
  }

  async function handleSession(req: Request) {
    const jsonHeaders = {
      "Content-Type": "application/json",
    };

    const session = await resolveSession(req.headers.get("cookie"), config, "server");

    return new Response(JSON.stringify({ session }), { headers: jsonHeaders });
  }

  async function handleSignOut(req?: Request) {
    await deleteStoredSession(req?.headers.get("cookie") ?? null, config);

    const res = new Response("Logged out");
    res.headers.set("Set-Cookie", clearSessionCookie());

    return res;
  }

  return {
    async GET(req: Request) {
      const action = getAction(req);

      if (action === "session") {
        return handleSession(req);
      }

      if (action === "signin") {
        return Response.redirect(new URL(pages.signIn, req.url));
      }

      if (action === "signout") {
        return Response.redirect(new URL(pages.signOut, req.url));
      }

      return new Response("Not found", { status: 404 });
    },
    async POST(req: Request) {
      const action = getAction(req);

      if (action === "signin") {
        return handleSignIn(req);
      }

      if (action === "signout") {
        return handleSignOut(req);
      }

      return new Response("Not found", { status: 404 });
    },
  };
}
