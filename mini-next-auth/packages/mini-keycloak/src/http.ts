import { createServer, IncomingMessage, ServerResponse } from "node:http";
import { AddressInfo } from "node:net";
import { createMiniKeycloak } from "./server.js";
import {
  loadRealmConfigFromFile,
  serializeRealmConfig,
  writeRealmConfigToFile,
} from "./realm-file.js";
import { MiniKeycloakConfig } from "./types.js";

async function nodeRequestToWebRequest(req: IncomingMessage) {
  const origin = `http://${req.headers.host ?? "localhost"}`;
  const url = new URL(req.url ?? "/", origin);
  const chunks: Uint8Array[] = [];

  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? new TextEncoder().encode(chunk) : chunk);
  }

  const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined;

  const headerEntries: [string, string][] = Object.entries(req.headers).flatMap(
    ([key, value]) =>
      Array.isArray(value)
        ? value.map((entry): [string, string] => [key, entry])
        : value
          ? [[key, value]]
          : []
  );

  return new Request(url, {
    method: req.method,
    headers: new Headers(headerEntries),
    body,
  });
}

async function sendWebResponse(
  res: ServerResponse,
  response: Response
) {
  res.statusCode = response.status;

  response.headers.forEach((value, key) => {
    if (key.toLowerCase() !== "set-cookie") {
      res.setHeader(key, value);
    }
  });

  const setCookies = response.headers.getSetCookie?.() ?? [];
  if (setCookies.length > 0) {
    res.setHeader("Set-Cookie", setCookies);
  }

  const buffer = Buffer.from(await response.arrayBuffer());
  res.end(buffer);
}

function createHomePage(baseUrl: string) {
  const html = `<!doctype html>
    <html lang="en">
      <head>
        <meta charset="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <title>mini-keycloak service</title>
        <style>
          body { margin: 0; font-family: ui-sans-serif, system-ui, sans-serif; background: #f4f4f5; color: #18181b; }
          main { max-width: 920px; margin: 0 auto; padding: 48px 24px; }
          .panel { background: white; border: 1px solid #e4e4e7; border-radius: 28px; padding: 32px; box-shadow: 0 8px 30px rgba(0,0,0,0.04); }
          h1 { font-size: 40px; margin: 12px 0; }
          p { line-height: 1.7; color: #52525b; }
          a { color: #27272a; }
          code { background: #f4f4f5; padding: 2px 6px; border-radius: 8px; }
        </style>
      </head>
      <body>
        <main>
          <section class="panel">
            <div style="text-transform:uppercase;letter-spacing:.2em;font-size:12px;color:#71717a;">mini-keycloak</div>
            <h1>Standalone issuer service</h1>
            <p>This service exposes Keycloak-like OIDC endpoints and UI flows. Try <a href="${baseUrl}/admin">/admin</a> or <a href="${baseUrl}/realms/demo/login">/realms/demo/login</a>.</p>
          </section>
        </main>
      </body>
    </html>`;

  return new Response(html, {
    headers: {
      "Content-Type": "text/html; charset=utf-8",
    },
  });
}

export async function createMiniKeycloakService(
  options: MiniKeycloakConfig & {
    realmFile?: string;
  } = {}
) {
  const { realmFile, ...config } = options;
  const fileConfig = realmFile
    ? await loadRealmConfigFromFile(realmFile)
    : null;
  const keycloak = createMiniKeycloak({
    ...fileConfig?.config,
    ...config,
    issuerPath: "",
  });

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const webRequest = await nodeRequestToWebRequest(req);
      const pathname = new URL(webRequest.url).pathname;
      let response: Response;

      if (pathname === "/") {
        response = createHomePage(new URL(webRequest.url).origin);
      } else if (pathname === "/admin" && webRequest.method === "GET") {
        response = await keycloak.adminPage(webRequest);
      } else if (/^\/admin\/events$/.test(pathname) && webRequest.method === "GET") {
        response = await keycloak.eventsPage(webRequest);
      } else if (/^\/admin\/realms\/[^/]+$/.test(pathname) && webRequest.method === "GET") {
        response = await keycloak.realmDetailPage(webRequest);
      } else if (/^\/admin\/realms\/[^/]+\/users\/[^/]+$/.test(pathname) && webRequest.method === "GET") {
        response = await keycloak.userDetailPage(webRequest);
      } else if (/^\/admin\/realms\/[^/]+\/clients\/[^/]+$/.test(pathname) && webRequest.method === "GET") {
        response = await keycloak.clientDetailPage(webRequest);
      } else if (pathname === "/admin/import" && webRequest.method === "POST") {
        if (!realmFile) {
          response = new Response("realm file is not configured", { status: 400 });
        } else {
          const imported = await loadRealmConfigFromFile(realmFile);
          await keycloak.importRealms(imported.config.realms ?? []);
          response = new Response(null, {
            status: 302,
            headers: {
              Location:
                "/admin?status=success&message=" +
                encodeURIComponent("Imported realm configuration from realm.json."),
            },
          });
        }
      } else if (pathname === "/admin/export" && webRequest.method === "GET") {
        const realmName = new URL(webRequest.url).searchParams.get("realm") ?? undefined;
        const realm = await keycloak.getRealm(realmName);

        if (!realm) {
          response = new Response("realm not found", { status: 404 });
        } else {
          await keycloak.recordEvent({
            type: "admin.realm.export",
            realmName: realm.name,
            status: "success",
            message: `Exported current config for realm ${realm.name}.`,
          });
          response = new Response(serializeRealmConfig(realm), {
            headers: {
              "Content-Type": "application/json; charset=utf-8",
              "Content-Disposition": `attachment; filename="${realm.name}-realm.json"`,
            },
          });
        }
      } else if (pathname === "/admin/export/save" && webRequest.method === "POST") {
        if (!realmFile) {
          response = new Response("realm file is not configured", { status: 400 });
        } else {
          const form = new URLSearchParams(await webRequest.text());
          const realmName = form.get("realm") ?? undefined;
          const realm = await keycloak.getRealm(realmName);

          if (!realm) {
            response = new Response("realm not found", { status: 404 });
          } else {
            await writeRealmConfigToFile(realmFile, realm);
            await keycloak.recordEvent({
              type: "admin.realm.export.save",
              realmName: realm.name,
              status: "success",
              message: `Saved current state for realm ${realm.name} back to realm.json.`,
            });
            response = new Response(null, {
              status: 302,
              headers: {
                Location:
                  "/admin?status=success&message=" +
                  encodeURIComponent("Saved current realm state back to realm.json."),
              },
            });
          }
        }
      } else if (pathname === "/admin/users" && webRequest.method === "POST") {
        response = await keycloak.createUser(webRequest);
      } else if (
        pathname === "/admin/users/delete" &&
        webRequest.method === "POST"
      ) {
        response = await keycloak.deleteUser(webRequest);
      } else if (pathname === "/admin/users/toggle" && webRequest.method === "POST") {
        response = await keycloak.toggleUser(webRequest);
      } else if (pathname === "/admin/users/password" && webRequest.method === "POST") {
        response = await keycloak.updateUserPassword(webRequest);
      } else if (pathname === "/admin/clients" && webRequest.method === "POST") {
        response = await keycloak.createClient(webRequest);
      } else if (
        pathname === "/admin/clients/delete" &&
        webRequest.method === "POST"
      ) {
        response = await keycloak.deleteClient(webRequest);
      } else if (
        pathname === "/admin/clients/toggle" &&
        webRequest.method === "POST"
      ) {
        response = await keycloak.toggleClient(webRequest);
      } else if (
        pathname === "/admin/clients/secret" &&
        webRequest.method === "POST"
      ) {
        response = await keycloak.regenerateClientSecret(webRequest);
      } else if (
        pathname === "/admin/sessions/revoke" &&
        webRequest.method === "POST"
      ) {
        response = await keycloak.revokeSession(webRequest);
      } else if (
        pathname === "/admin/tokens/revoke" &&
        webRequest.method === "POST"
      ) {
        response = await keycloak.revokeToken(webRequest);
      } else if (
        /^\/realms\/[^/]+\/login$/.test(pathname) &&
        webRequest.method === "GET"
      ) {
        response = await keycloak.loginPage(webRequest);
      } else if (
        /^\/realms\/[^/]+\/login$/.test(pathname) &&
        webRequest.method === "POST"
      ) {
        response = await keycloak.login(webRequest);
      } else if (
        /^\/realms\/[^/]+\/\.well-known\/openid-configuration$/.test(pathname) &&
        webRequest.method === "GET"
      ) {
        response = await keycloak.discovery(webRequest);
      } else if (
        /^\/realms\/[^/]+\/protocol\/openid-connect\/auth$/.test(pathname) &&
        webRequest.method === "GET"
      ) {
        response = await keycloak.authorize(webRequest);
      } else if (
        /^\/realms\/[^/]+\/protocol\/openid-connect\/token$/.test(pathname) &&
        webRequest.method === "POST"
      ) {
        response = await keycloak.token(webRequest);
      } else if (
        /^\/realms\/[^/]+\/protocol\/openid-connect\/userinfo$/.test(pathname) &&
        webRequest.method === "GET"
      ) {
        response = await keycloak.userInfo(webRequest);
      } else if (
        /^\/realms\/[^/]+\/protocol\/openid-connect\/certs$/.test(pathname) &&
        webRequest.method === "GET"
      ) {
        response = await keycloak.certs();
      } else if (
        /^\/realms\/[^/]+\/protocol\/openid-connect\/logout$/.test(pathname) &&
        webRequest.method === "GET"
      ) {
        response = await keycloak.logout(webRequest);
      } else if (
        /^\/realms\/[^/]+\/protocol\/openid-connect\/revoke$/.test(pathname) &&
        webRequest.method === "POST"
      ) {
        response = await keycloak.revoke(webRequest);
      } else if (
        /^\/realms\/[^/]+\/protocol\/openid-connect\/introspect$/.test(pathname) &&
        webRequest.method === "POST"
      ) {
        response = await keycloak.introspect(webRequest);
      } else {
        response = new Response("Not found", { status: 404 });
      }

      await sendWebResponse(res, response);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Unknown error";
      res.statusCode = 500;
      res.setHeader("Content-Type", "text/plain; charset=utf-8");
      res.end(message);
    }
  });

  return {
    keycloak,
    listen(port: number, host = "127.0.0.1") {
      return new Promise<{ port: number; host: string }>((resolve, reject) => {
        server.once("error", reject);
        server.listen(port, host, () => {
          server.off("error", reject);
          const address = server.address() as AddressInfo;
          resolve({ port: address.port, host: address.address });
        });
      });
    },
    close() {
      return new Promise<void>((resolve, reject) => {
        server.close((error?: Error | null) => {
          if (error) {
            reject(error);
            return;
          }

          resolve();
        });
      });
    },
  };
}
