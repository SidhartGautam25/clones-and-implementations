// src/handlers.ts

import { clearSessionCookie, setSessionCookie } from "../shared/cookie.js";
import { createToken } from "../shared/jwt.js";
import { MiniAuthConfig, Provider } from "../shared/types.js";
import {
  canSignIn,
  createSessionForUser,
  deleteStoredSession,
  getOAuthProvider,
  getAuthPages,
  resolveUserFromAccount,
  resolveSessionState,
} from "./session-store.js";
import {
  createOAuthAuthorizationRequest,
  finishOAuthCallback,
  getOAuthCallbackProvider,
  isOAuthProvider,
} from "../providers/oauth.js";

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
      "server",
      new URL(req.url).origin
    );

    const res = new Response(JSON.stringify({ session: state.session }), {
      headers: jsonHeaders,
    });

    if (state.invalidated) {
      res.headers.set("Set-Cookie", clearSessionCookie());
      return res;
    }

    if ((state.refreshed || state.rotated) && state.token) {
      const sessionStrategy =
        config.session?.strategy ?? (config.adapter ? "database" : "jwt");
      res.headers.set(
        "Set-Cookie",
        sessionStrategy === "database"
          ? setSessionCookie(
              state.cookieValue ?? "",
              config.session?.maxAge ?? 86400
            )
          : setSessionCookie(
              createToken(
                state.token,
                config.secret,
                config.session?.maxAge ?? 86400
              ),
              config.session?.maxAge ?? 86400
            )
      );
    }

    return res;
  }

  async function handleSignOut(req?: Request, redirectTo?: string | null) {
    const cookieHeader = req?.headers.get("cookie") ?? null;
    const sessionState = req
      ? await resolveSessionState(cookieHeader, config, "server", new URL(req.url).origin)
      : {
          session: null,
          token: null,
          refreshed: false,
          rotated: false,
          invalidated: false,
          cookieValue: null,
        };

    await deleteStoredSession(cookieHeader, config);

    let logoutLocation = redirectTo ?? pages.signOut;
    const account = sessionState.token?.account;

    if (account) {
      const provider = getOAuthProvider(config, account.provider);

      if (provider?.revokeToken) {
        const redirectUri = req?.url;

        try {
          await provider.revokeToken({
            token: account.accessToken,
            tokenTypeHint: "access_token",
            redirectUri,
          });
        } catch {}

        const refreshToken = account.refreshToken ?? account.refresh_token;

        if (refreshToken) {
          try {
            await provider.revokeToken({
              token: refreshToken,
              tokenTypeHint: "refresh_token",
              redirectUri,
            });
          } catch {}
        }
      }

      if (provider?.createLogoutUrl) {
        const resolvedUrl = await provider.createLogoutUrl({
          postLogoutRedirectUri: redirectTo ?? pages.signOut,
          idTokenHint:
            typeof account.idToken === "string" ? account.idToken : undefined,
          redirectUri: req?.url,
        });

        logoutLocation =
          typeof resolvedUrl === "string" ? resolvedUrl : resolvedUrl.toString();
      }
    }

    const res =
      req && logoutLocation
        ? createRedirectResponse(new URL(logoutLocation, req.url))
        : new Response("Logged out");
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

        const user = await resolveUserFromAccount(
          result.user,
          result.account,
          config
        );
        const sessionCookie = await createSessionForUser(
          user,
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
        const url = new URL(req.url);
        return handleSignOut(req, url.searchParams.get("redirectTo"));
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
