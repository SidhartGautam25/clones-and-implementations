// src/handlers.ts

import { clearSessionCookie, setSessionCookie } from "./cookie.js";
import { createToken } from "./jwt.js";
import { MiniAuthConfig, Provider } from "./types.js";
import {
  canSignIn,
  createSessionForUser,
  deleteStoredSession,
  getAuthPages,
  resolveSessionState,
} from "./session-store.js";
import {
  createOAuthAuthorizationRequest,
  finishOAuthCallback,
  getOAuthCallbackProvider,
  isOAuthProvider,
} from "./oauth.js";

function getCredentialsProvider(providers: Provider[]) {
  return providers.find((provider) => provider.type === "credentials") ?? null;
}

function getProviderById(providers: Provider[], providerId: string) {
  return providers.find((provider) => provider.id === providerId) ?? null;
}

function createRedirectResponse(location: string | URL) {
  return new Response(null, {
    status: 302,
    headers: {
      Location: typeof location === "string" ? location : location.toString(),
    },
  });
}

export function createHandlers(
  config: MiniAuthConfig,
  providers: Provider[] = []
) {
  const pages = getAuthPages(config);

  function getAction(req: Request) {
    const { pathname } = new URL(req.url);
    const segments = pathname.split("/").filter(Boolean);
    const callbackIndex = segments.indexOf("callback");

    if (callbackIndex >= 0) {
      return "callback";
    }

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

    const state = await resolveSessionState(
      req.headers.get("cookie"),
      config,
      "server"
    );

    const res = new Response(JSON.stringify({ session: state.session }), {
      headers: jsonHeaders,
    });

    if (state.refreshed && state.token) {
      res.headers.set(
        "Set-Cookie",
        setSessionCookie(
          createToken(state.token, config.secret),
          config.session?.maxAge ?? 86400
        )
      );
    }

    return res;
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
        const url = new URL(req.url);
        const providerId = url.searchParams.get("provider");

        if (!providerId) {
          return Response.redirect(new URL(pages.signIn, req.url));
        }

        const provider = getProviderById(providers, providerId);

        if (isOAuthProvider(provider)) {
          return createOAuthAuthorizationRequest({
            provider,
            origin: url.origin,
            redirectTo: url.searchParams.get("redirectTo"),
          });
        }

        return Response.redirect(new URL(pages.signIn, req.url));
      }

      if (action === "callback") {
        const provider = getOAuthCallbackProvider(
          req,
          providers.filter(isOAuthProvider)
        );

        if (!provider) {
          return new Response("Provider not supported", { status: 400 });
        }

        const result = await finishOAuthCallback({
          req,
          provider,
        });

        if (!result.ok) {
          const redirectUrl = new URL(pages.error, req.url);
          redirectUrl.searchParams.set("error", result.error);
          const res = createRedirectResponse(redirectUrl);

          for (const cookie of result.clearCookies) {
            res.headers.append("Set-Cookie", cookie);
          }

          return res;
        }

        const sessionCookie = await createSessionForUser(
          result.user,
          config,
          result.account
        );
        const res = createRedirectResponse(new URL(result.callbackUrl, req.url));
        res.headers.append("Set-Cookie", sessionCookie);

        for (const cookie of result.clearCookies) {
          res.headers.append("Set-Cookie", cookie);
        }

        return res;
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
