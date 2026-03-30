import { exchangeMockAuthorizationCode } from "@/lib/mock-oidc";

export async function POST(req: Request) {
  const body = await req.text();
  const params = new URLSearchParams(body);
  const code = params.get("code");

  if (!code) {
    return Response.json({ error: "invalid_request" }, { status: 400 });
  }

  const tokenSet = await exchangeMockAuthorizationCode({
    code,
    codeVerifier: params.get("code_verifier") ?? undefined,
    clientId: params.get("client_id") ?? "mini-auth-demo-client",
    issuer: `${new URL(req.url).origin}/api/mock-oidc`,
  });

  if (!tokenSet) {
    return Response.json({ error: "invalid_grant" }, { status: 400 });
  }

  return Response.json({
    access_token: tokenSet.accessToken,
    id_token: tokenSet.idToken,
    token_type: tokenSet.tokenType,
    expires_in: tokenSet.expiresIn,
    scope: tokenSet.scope,
  });
}
