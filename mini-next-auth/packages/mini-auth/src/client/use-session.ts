"use client";

import {
  createContext,
  createElement,
  ReactNode,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";
import { Session } from "../shared/types.js";
export { signIn, signOut } from "./client-helpers.js";
export type { SignInOptions, SignOutOptions } from "./client-helpers.js";

const DEFAULT_SESSION_PATH = "/api/auth/session";

export type SessionStatus =
  | "loading"
  | "authenticated"
  | "unauthenticated";

type SessionContextValue = {
  data: Session | null;
  status: SessionStatus;
  update: () => Promise<Session | null>;
};

const SessionContext = createContext<SessionContextValue | null>(null);

function useSessionState(initialSession?: Session | null, enabled = true) {
  const [data, setData] = useState<Session | null>(initialSession ?? null);
  const [status, setStatus] = useState<SessionStatus>(
    initialSession === undefined
      ? "loading"
      : initialSession
        ? "authenticated"
        : "unauthenticated"
  );

  const update = useCallback(async () => {
    setStatus("loading");

    const res = await fetch(DEFAULT_SESSION_PATH, { credentials: "include" });
    const payload = (await res.json()) as { session: Session | null };
    const session = payload.session ?? null;

    setData(session);
    setStatus(session ? "authenticated" : "unauthenticated");

    return session;
  }, []);

  useEffect(() => {
    if (!enabled || initialSession !== undefined) {
      return;
    }

    void update();
  }, [enabled, initialSession, update]);

  return { data, status, update };
}

export function SessionProvider({
  children,
  session,
}: {
  children: ReactNode;
  session?: Session | null;
}) {
  const value = useSessionState(session);

  return createElement(SessionContext.Provider, { value }, children);
}

export function useSession() {
  const context = useContext(SessionContext);
  const fallback = useSessionState(undefined, !context);
  const source = context ?? fallback;

  return useMemo(
    () => ({
      data: source.data,
      status: source.status,
      update: source.update,
    }),
    [source]
  );
}
