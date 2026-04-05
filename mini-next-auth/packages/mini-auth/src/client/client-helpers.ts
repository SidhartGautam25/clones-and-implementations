import { AuthPages } from "../shared/types.js";

export type SignInOptions = {
  redirectTo?: string;
} & Record<string, string>;

export type SignOutOptions = {
  redirectTo?: string;
};

const DEFAULT_SIGNIN_PATH = "/api/auth/signin";
const DEFAULT_SIGNOUT_PATH = "/api/auth/signout";

export function createClientHelpers(pages?: AuthPages) {
  return {
    signIn,
    signOut(options?: SignOutOptions) {
      return signOut({
        redirectTo: options?.redirectTo ?? pages?.signIn ?? "/login",
      });
    },
  };
}

export async function signIn(provider: string, options: SignInOptions) {
  if (provider !== "credentials") {
    const signinUrl = new URL(DEFAULT_SIGNIN_PATH, window.location.origin);
    signinUrl.searchParams.set("provider", provider);

    if (options.redirectTo) {
      signinUrl.searchParams.set("redirectTo", options.redirectTo);
    }

    window.location.assign(signinUrl.toString());

    return {
      ok: true,
      error: null,
      status: 200,
    };
  }

  const res = await fetch(DEFAULT_SIGNIN_PATH, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({
      provider,
      ...options,
    }),
  });

  if (!res.ok) {
    return {
      ok: false,
      error: await res.text(),
      status: res.status,
    };
  }

  if (typeof window !== "undefined") {
    window.location.assign(options.redirectTo ?? "/dashboard");
  }

  return {
    ok: true,
    error: null,
    status: res.status,
  };
}

export async function signOut(options?: SignOutOptions) {
  if (typeof window === "undefined") {
    return;
  }

  const signoutUrl = new URL(DEFAULT_SIGNOUT_PATH, window.location.origin);

  if (options?.redirectTo) {
    signoutUrl.searchParams.set("redirectTo", options.redirectTo);
  }

  window.location.assign(signoutUrl.toString());
}
