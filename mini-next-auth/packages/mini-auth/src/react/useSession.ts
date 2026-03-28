"use client";

import { useCallback, useEffect, useState } from "react";

export type SignInOptions = {
  email: string;
  password: string;
  redirectTo?: string;
};

export type SignOutOptions = {
  /** Where to send the browser after the session cookie is cleared */
  redirectTo?: string;
};

const DEFAULT_LOGIN_PATH = "/api/auth/login";
const DEFAULT_SESSION_PATH = "/api/auth/session";
const DEFAULT_LOGOUT_PATH = "/api/auth/logout";

export async function signIn(options: SignInOptions) {
  const res = await fetch(DEFAULT_LOGIN_PATH, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({
      email: options.email,
      password: options.password,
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
  await fetch(DEFAULT_LOGOUT_PATH, { method: "POST", credentials: "include" });
  if (typeof window === "undefined") return;
  window.location.assign(options?.redirectTo ?? "/login");
}

export function useSession() {
  const [session, setSession] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(() => {
    setLoading(true);
    fetch(DEFAULT_SESSION_PATH, { credentials: "include" })
      .then((res) => res.json())
      .then((data) => {
        setSession(data.session);
        setLoading(false);
      });
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  return { session, loading, refresh, signOut };
}
