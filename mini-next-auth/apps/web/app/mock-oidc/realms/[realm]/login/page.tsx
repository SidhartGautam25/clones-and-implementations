import { notFound } from "next/navigation";
import { miniKeycloak } from "@/lib/keycloak";

export default async function MiniKeycloakLoginPage({
  params,
  searchParams,
}: {
  params: Promise<{ realm: string }>;
  searchParams: Promise<{ error?: string }>;
}) {
  const { realm } = await params;
  const { error } = await searchParams;
  const data = await miniKeycloak.getLoginPageData(realm);

  if (!data) {
    notFound();
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-5xl flex-col gap-8 px-6 py-10">
      <div className="grid gap-8 lg:grid-cols-[1.2fr_0.8fr]">
        <section className="rounded-[2rem] border border-zinc-200 bg-white p-8 shadow-sm">
          <p className="text-sm uppercase tracking-[0.2em] text-zinc-500">
            mini-keycloak realm
          </p>
          <h1 className="mt-3 text-4xl font-semibold text-zinc-900">
            Sign in to {data.realm}
          </h1>
          <p className="mt-3 max-w-xl text-sm text-zinc-600">
            This is the issuer-side login page. In a real deployment, the app
            redirects here and the identity provider authenticates the user
            before sending an authorization code back.
          </p>

          <form
            method="post"
            action={`/api/mock-oidc/realms/${data.realm}/login`}
            className="mt-8 space-y-4"
          >
            <label className="block text-sm text-zinc-700">
              Username or email
              <input
                name="username"
                defaultValue={data.users[0]?.preferredUsername ?? ""}
                className="mt-1 w-full rounded-2xl border border-zinc-300 px-4 py-3"
              />
            </label>
            <label className="block text-sm text-zinc-700">
              Password
              <input
                name="password"
                type="password"
                defaultValue="123456"
                className="mt-1 w-full rounded-2xl border border-zinc-300 px-4 py-3"
              />
            </label>
            {error ? (
              <p className="rounded-2xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700">
                {error}
              </p>
            ) : null}
            <button
              type="submit"
              className="rounded-full bg-zinc-900 px-5 py-3 text-sm font-medium text-white"
            >
              Continue
            </button>
          </form>
        </section>

        <aside className="space-y-4">
          <div className="rounded-[2rem] border border-zinc-200 bg-white p-6 shadow-sm">
            <h2 className="text-lg font-semibold text-zinc-900">Demo users</h2>
            <div className="mt-4 space-y-3">
              {data.users.map((user) => (
                <div
                  key={user.sub}
                  className="rounded-2xl border border-zinc-200 bg-zinc-50 p-4"
                >
                  <p className="font-medium text-zinc-900">{user.name}</p>
                  <p className="text-sm text-zinc-600">
                    {user.preferredUsername} · {user.email}
                  </p>
                  <p className="mt-1 text-xs text-zinc-500">
                    demo password: <code>123456</code>
                  </p>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-[2rem] border border-zinc-200 bg-white p-6 shadow-sm">
            <h2 className="text-lg font-semibold text-zinc-900">
              Registered clients
            </h2>
            <div className="mt-4 space-y-3">
              {data.clients.map((client) => (
                <div
                  key={client.clientId}
                  className="rounded-2xl border border-zinc-200 bg-zinc-50 p-4"
                >
                  <p className="font-medium text-zinc-900">{client.clientId}</p>
                  <p className="text-sm text-zinc-600">
                    {client.public ? "Public" : "Confidential"} ·{" "}
                    {client.tokenEndpointAuthMethod}
                  </p>
                </div>
              ))}
            </div>
            <a
              href="/mock-oidc/admin"
              className="mt-5 inline-block text-sm font-medium text-zinc-700 underline"
            >
              Open admin overview
            </a>
          </div>
        </aside>
      </div>
    </main>
  );
}
