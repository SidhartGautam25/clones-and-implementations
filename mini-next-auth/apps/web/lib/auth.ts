import { headers } from "next/headers";
import { CredentialsProvider, MiniAuth } from "mini-auth";
import { users } from "./users";

const miniAuth = MiniAuth({
  secret: "super-secret",
  providers: [
    CredentialsProvider({
      async authorize(credentials) {
        const user = users.find(
          (entry) =>
            entry.email === credentials.email &&
            entry.password === credentials.password
        );

        if (!user) {
          return null;
        }

        return {
          id: user.id,
          email: user.email,
          role: user.role,
        };
      },
    }),
  ],
  callbacks: {
    async jwt({ token, user }) {
      if (!user) {
        return token;
      }

      return {
        ...token,
        role: user.role ?? "user",
      };
    },
    async session({ session, token }) {
      return {
        ...session,
        user: session.user
          ? {
              ...session.user,
              role:
                typeof token.role === "string" ? token.role : session.user.role,
            }
          : undefined,
        role: typeof token.role === "string" ? token.role : undefined,
      };
    },
    async authorized({ auth }) {
      return Boolean(auth?.user);
    },
  },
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
