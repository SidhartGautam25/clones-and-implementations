"use client";

import { useCallback, useEffect, useState } from "react";

export type SignOutOptions = {
  /** Where to send the browser after the session cookie is cleared */
  redirectTo?: string;
};

const DEFAULT_SESSION_PATH = "/api/auth/session";
const DEFAULT_LOGOUT_PATH = "/api/auth/logout";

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