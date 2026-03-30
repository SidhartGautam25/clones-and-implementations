import { createMiniKeycloak } from "mini-keycloak";

export const miniKeycloak = createMiniKeycloak({
  issuerPath: "/api/mock-oidc",
  clientId: "mini-auth-demo-client",
});
