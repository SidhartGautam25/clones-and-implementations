"use client";

import { useCallback, useEffect, useState } from "react";
import { Session } from "../types.js";
import { signOut } from "./client-helpers.js";
export { signIn, signOut } from "./client-helpers.js";
export type { SignInOptions, SignOutOptions } from "./client-helpers.js";

const DEFAULT_SESSION_PATH = "/api/auth/session";

export type SessionStatus =
  | "loading"
  | "authenticated"
  | "unauthenticated";

export function useSession() {
  const [data, setData] = useState<Session | null>(null);
  const [status, setStatus] = useState<SessionStatus>("loading");

  const refresh = useCallback(() => {
    setStatus("loading");
    fetch(DEFAULT_SESSION_PATH, { credentials: "include" })
      .then((res) => res.json())
      .then((data) => {
        const session = (data.session ?? null) as Session | null;
        setData(session);
        setStatus(session ? "authenticated" : "unauthenticated");
      });
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  return {
    data,
    session: data,
    status,
    loading: status === "loading",
    refresh,
    update: refresh,
    signOut,
  };
}
