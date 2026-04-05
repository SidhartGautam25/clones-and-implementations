"use client";

import { useState } from "react";
import { signIn } from "mini-auth";

const miniKeycloakBaseUrl =
  process.env.NEXT_PUBLIC_MINI_KEYCLOAK_BASE_URL ?? "http://localhost:8080";

export function LoginForm() {
  const [email, setEmail] = useState("navneet@test.com");
  const [password, setPassword] = useState("123456");
  const [error, setError] = useState("");

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError("");

    const res = await signIn("credentials", {
      email,
      password,
      redirectTo: "/dashboard",
    });

    if (!res.ok) {
      setError("Invalid credentials (demo: navneet@test.com / 123456)");
    }
  }

  return (
    <div className="mx-auto flex min-h-[60vh] max-w-md flex-col justify-center gap-6 px-4">
      <h1 className="text-2xl font-semibold">Sign in (mini-auth demo)</h1>
      <form onSubmit={handleSubmit} className="flex flex-col gap-4">
        <label className="flex flex-col gap-1 text-sm">
          Email
          <input
            className="rounded border border-zinc-300 px-3 py-2 dark:border-zinc-600"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            autoComplete="email"
          />
        </label>
        <label className="flex flex-col gap-1 text-sm">
          Password
          <input
            className="rounded border border-zinc-300 px-3 py-2 dark:border-zinc-600"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
          />
        </label>
        {error ? (
          <p className="text-sm text-red-600 dark:text-red-400">{error}</p>
        ) : null}
        <button
          type="submit"
          className="rounded-full bg-zinc-900 px-4 py-2 text-white dark:bg-zinc-100 dark:text-zinc-900"
        >
          Sign in
        </button>
      </form>
      <div className="flex items-center gap-3">
        <div className="h-px flex-1 bg-zinc-200 dark:bg-zinc-800" />
        <span className="text-xs uppercase tracking-[0.2em] text-zinc-400">
          or
        </span>
        <div className="h-px flex-1 bg-zinc-200 dark:bg-zinc-800" />
      </div>
      <a
        href="/api/auth/signin?provider=keycloak&redirectTo=%2Fdashboard"
        className="rounded-full border border-zinc-300 bg-white px-4 py-2 text-center text-sm font-medium text-zinc-900 transition-colors hover:bg-zinc-50 dark:border-zinc-600 dark:bg-zinc-900 dark:text-zinc-100 dark:hover:bg-zinc-800"
      >
        Sign in with Keycloak service
      </a>
      <p className="text-sm text-zinc-500">
        Both credentials and the standalone Keycloak-like issuer redirect to{" "}
        <code>/dashboard</code>, which is protected by middleware.
      </p>
      <a
        href={`${miniKeycloakBaseUrl}/admin`}
        className="text-sm font-medium text-zinc-700 underline underline-offset-4"
      >
        Open the mini-keycloak admin view
      </a>
    </div>
  );
}
