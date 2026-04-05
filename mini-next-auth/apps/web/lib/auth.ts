import { headers } from "next/headers";
import { CredentialsProvider, MiniAuth } from "mini-auth";
import { FileAdapter } from "mini-auth/adapters";
import { KeycloakProvider } from "mini-auth-oidc";
import { users } from "./users";

const miniKeycloakBaseUrl =
  process.env.NEXT_PUBLIC_MINI_KEYCLOAK_BASE_URL ?? "http://localhost:8080";

export const { handlers, auth, signIn, signOut } = MiniAuth({
  secret: "super-secret",
  pages: {
    signIn: "/login",
  },
  session: {
    strategy: "jwt",
    maxAge: 60 * 60 * 24,
  },
  adapter: FileAdapter({
    filePath: `${process.cwd()}/.data/mini-auth.json`,
  }),
  getRequestContext: async () => {
    const headerStore = await headers();
    const host = headerStore.get("x-forwarded-host") ?? headerStore.get("host");
    const proto =
      headerStore.get("x-forwarded-proto") ??
      (host?.startsWith("localhost") ? "http" : "https");

    return {
      cookieHeader: headerStore.get("cookie"),
      origin: host ? `${proto}://${host}` : null,
    };
  },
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
    KeycloakProvider({
      issuer: `${miniKeycloakBaseUrl}/realms/demo`,
      clientId: "mini-auth-demo-client",
      id: "keycloak",
      name: "Keycloak",
      scope: "openid profile email offline_access",
      checks: ["state", "pkce", "nonce"],
      requireIdToken: true,
      useRevocationEndpoint: true,
      useIntrospectionEndpoint: true,
      mapProfileToUser(profile) {
        return {
          id: typeof profile.sub === "string" ? profile.sub : "keycloak-demo",
          email:
            typeof profile.email === "string"
              ? profile.email
              : "keycloak-demo@test.com",
          role: "admin",
        };
      },
    }),
  ],
  callbacks: {
    async signIn({ user, credentials, provider }) {
      if (provider === "keycloak") {
        return Boolean(user.email);
      }

      return (
        provider === "credentials" &&
        Boolean(user.email) &&
        credentials.email === user.email
      );
    },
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
