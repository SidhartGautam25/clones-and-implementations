import { miniKeycloak } from "@/lib/keycloak";

export default async function MockOidcAdminPage() {
  const snapshot = await miniKeycloak.getAdminSnapshot();

  return (
    <main className="mx-auto flex min-h-screen max-w-5xl flex-col gap-8 px-6 py-10">
      <div className="space-y-2">
        <p className="text-sm uppercase tracking-[0.2em] text-zinc-500">
          mini-keycloak admin
        </p>
        <h1 className="text-3xl font-semibold text-zinc-900">
          Issuer overview
        </h1>
        <p className="max-w-2xl text-sm text-zinc-600">
          This page lets us inspect realms, clients, users, and active token
          state from the Keycloak-like package layer.
        </p>
      </div>

      <section className="grid gap-4 md:grid-cols-3">
        <div className="rounded-3xl border border-zinc-200 bg-white p-5">
          <p className="text-sm text-zinc-500">Authorization codes</p>
          <p className="mt-2 text-3xl font-semibold">
            {snapshot.tokenCounts.authorizationCodes}
          </p>
        </div>
        <div className="rounded-3xl border border-zinc-200 bg-white p-5">
          <p className="text-sm text-zinc-500">Access tokens</p>
          <p className="mt-2 text-3xl font-semibold">
            {snapshot.tokenCounts.accessTokens}
          </p>
        </div>
        <div className="rounded-3xl border border-zinc-200 bg-white p-5">
          <p className="text-sm text-zinc-500">Refresh tokens</p>
          <p className="mt-2 text-3xl font-semibold">
            {snapshot.tokenCounts.refreshTokens}
          </p>
        </div>
      </section>

      <section className="space-y-6">
        {snapshot.realms.map((realm) => (
          <div
            key={realm.name}
            className="rounded-3xl border border-zinc-200 bg-white p-6"
          >
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <h2 className="text-2xl font-semibold text-zinc-900">
                  Realm: {realm.name}
                </h2>
                <p className="text-sm text-zinc-500">
                  {realm.userCount} users, {realm.clientCount} clients
                </p>
              </div>
              <a
                href={`/mock-oidc/realms/${realm.name}/login`}
                className="rounded-full border border-zinc-300 px-4 py-2 text-sm font-medium text-zinc-800 hover:bg-zinc-50"
              >
                Open issuer login
              </a>
            </div>

            <div className="mt-6 grid gap-6 lg:grid-cols-2">
              <div>
                <h3 className="text-sm font-semibold uppercase tracking-[0.18em] text-zinc-500">
                  Users
                </h3>
                <div className="mt-3 space-y-3">
                  {realm.users.map((user) => (
                    <div
                      key={user.sub}
                      className="rounded-2xl border border-zinc-200 bg-zinc-50 p-4"
                    >
                      <p className="font-medium text-zinc-900">{user.name}</p>
                      <p className="text-sm text-zinc-600">
                        {user.preferredUsername} · {user.email}
                      </p>
                      <p className="mt-1 text-xs text-zinc-500">
                        sub: {user.sub}
                      </p>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <h3 className="text-sm font-semibold uppercase tracking-[0.18em] text-zinc-500">
                  Clients
                </h3>
                <div className="mt-3 space-y-3">
                  {realm.clients.map((client) => (
                    <div
                      key={client.clientId}
                      className="rounded-2xl border border-zinc-200 bg-zinc-50 p-4"
                    >
                      <p className="font-medium text-zinc-900">
                        {client.clientId}
                      </p>
                      <p className="text-sm text-zinc-600">
                        {client.public ? "Public" : "Confidential"} ·{" "}
                        {client.tokenEndpointAuthMethod}
                      </p>
                      <p className="mt-2 text-xs text-zinc-500">
                        Redirects: {client.redirectUris.join(", ")}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        ))}
      </section>
    </main>
  );
}
