import { AuthPages } from "../types.js";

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
  await fetch(DEFAULT_SIGNOUT_PATH, { method: "POST", credentials: "include" });
  if (typeof window === "undefined") return;
  window.location.assign(options?.redirectTo ?? "/login");
}
