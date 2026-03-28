"use client";

import { signOut } from "mini-auth";

export function LogoutButton() {
  return (
    <button
      type="button"
      className="rounded-full border border-zinc-300 bg-white px-4 py-2 text-sm font-medium text-zinc-900 transition-colors hover:bg-zinc-50 dark:border-zinc-600 dark:bg-zinc-900 dark:text-zinc-100 dark:hover:bg-zinc-800"
      onClick={() => signOut({ redirectTo: "/login" })}
    >
      Log out
    </button>
  );
}
