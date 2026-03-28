import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { auth } from "@/lib/auth";
import { LogoutButton } from "./logout-button";

export default async function DashboardPage() {
  const h = await headers();
  const cookie = h.get("cookie") ?? "";
  const session = await auth(
    new Request("http://localhost", { headers: { cookie } })
  );

  if (!session?.user) {
    redirect("/login");
  }

  const { email, id } = session.user;

  return (
    <div className="mx-auto flex min-h-[60vh] max-w-lg flex-col gap-6 px-4 py-12">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <h1 className="text-2xl font-semibold tracking-tight">Dashboard</h1>
        <LogoutButton />
      </header>
      <div className="rounded-2xl border border-zinc-200 bg-zinc-50 p-6 dark:border-zinc-800 dark:bg-zinc-900/40">
        <p className="text-sm text-zinc-500 dark:text-zinc-400">Signed in as</p>
        <p className="mt-1 text-lg font-medium text-zinc-900 dark:text-zinc-50">
          {email}
        </p>
        <p className="mt-3 text-xs text-zinc-400">User id: {id}</p>
      </div>
      <p className="text-sm text-zinc-500">
        This route is protected by mini-auth middleware; only users with a valid
        session cookie can open it.
      </p>
    </div>
  );
}
