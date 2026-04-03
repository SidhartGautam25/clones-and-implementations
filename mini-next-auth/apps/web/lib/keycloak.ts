import { createMiniKeycloak } from "mini-keycloak";

export const miniKeycloak = createMiniKeycloak({
  issuerPath: "/api/mock-oidc",
  clientId: "mini-auth-demo-client",
  persistencePath: `${process.cwd()}/.data/mini-keycloak.json`,
  realms: [
    {
      name: "demo",
      users: [
        {
          sub: "navneet-keycloak",
          email: "navneet@test.com",
          name: "Navneet Demo",
          preferredUsername: "navneet",
          password: "123456",
        },
        {
          sub: "sidharth-keycloak",
          email: "sidharth@test.com",
          name: "Sidharth Demo",
          preferredUsername: "sidharth",
          password: "123456",
        },
      ],
      clients: [
        {
          clientId: "mini-auth-demo-client",
          public: true,
          tokenEndpointAuthMethod: "none",
          redirectUris: [
            "http://localhost:3000/api/auth/callback/keycloak",
            "http://localhost:3001/api/auth/callback/keycloak",
          ],
          postLogoutRedirectUris: [
            "http://localhost:3000/login",
            "http://localhost:3001/login",
          ],
        },
        {
          clientId: "mini-auth-confidential-client",
          clientSecret: "mini-auth-confidential-secret",
          tokenEndpointAuthMethod: "client_secret_basic",
          redirectUris: [
            "http://localhost:3000/api/auth/callback/keycloak-confidential",
            "http://localhost:3001/api/auth/callback/keycloak-confidential",
          ],
          postLogoutRedirectUris: [
            "http://localhost:3000/login",
            "http://localhost:3001/login",
          ],
        },
      ],
    },
  ],
});
