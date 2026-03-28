import { headers } from "next/headers";
import { MiniAuth } from "mini-auth";

const miniAuth = MiniAuth({
  secret: "super-secret",
});

export const { handlers } = miniAuth;

export async function auth(req?: Request) {
  if (req) {
    return miniAuth.auth(req);
  }

  const headerStore = await headers();
  const cookie = headerStore.get("cookie") ?? "";

  return miniAuth.auth(new Request("http://localhost", { headers: { cookie } }));
}
