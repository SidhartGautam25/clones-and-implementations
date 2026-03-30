import { createMockAuthorizationCode } from "@/lib/mock-oidc";

export async function GET(req: Request) {
  const url = new URL(req.url);
  const redirectUri = url.searchParams.get("redirect_uri");
  const state = url.searchParams.get("state");

  if (!redirectUri) {
    return new Response("Missing redirect_uri", { status: 400 });
  }

  const callbackUrl = new URL(redirectUri);
  const code = createMockAuthorizationCode({
    provider: "keycloak",
    nonce: url.searchParams.get("nonce") ?? undefined,
    codeChallenge: url.searchParams.get("code_challenge") ?? undefined,
    codeChallengeMethod:
      url.searchParams.get("code_challenge_method") ?? undefined,
  });

  callbackUrl.searchParams.set("code", code);

  if (state) {
    callbackUrl.searchParams.set("state", state);
  }

  return Response.redirect(callbackUrl);
}
