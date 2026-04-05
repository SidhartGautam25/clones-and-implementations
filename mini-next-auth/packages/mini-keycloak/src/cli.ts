import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createMiniKeycloakService } from "./http.js";

const currentDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(currentDir, "..", "..", "..");

function readArg(name: string) {
  const index = process.argv.indexOf(name);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

async function main() {
  const port = Number(readArg("--port") ?? process.env.MINI_KEYCLOAK_PORT ?? 8080);
  const host = readArg("--host") ?? process.env.MINI_KEYCLOAK_HOST ?? "127.0.0.1";
  const realmFile =
    readArg("--realm-file") ??
    process.env.MINI_KEYCLOAK_REALM_FILE ??
    resolve(repoRoot, "config/mini-keycloak/realm.json");
  const persistencePath =
    readArg("--persistence") ??
    process.env.MINI_KEYCLOAK_DATA_FILE ??
    resolve(repoRoot, ".data/mini-keycloak.json");

  const service = await createMiniKeycloakService({
    realmFile,
    persistencePath,
  });

  const address = await service.listen(port, host);
  const printableHost = address.host === "::" ? "localhost" : address.host;
  console.log(
    `mini-keycloak listening on http://${printableHost}:${address.port}`
  );
  console.log(`realm file: ${realmFile}`);
  console.log(`data file: ${persistencePath}`);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
