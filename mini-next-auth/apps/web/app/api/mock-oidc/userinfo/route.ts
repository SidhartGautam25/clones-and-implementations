import { getMockUserProfile } from "@/lib/mock-oidc";

export async function GET(req: Request) {
  const authHeader = req.headers.get("authorization");
  const accessToken = authHeader?.startsWith("Bearer ")
    ? authHeader.slice("Bearer ".length)
    : null;

  if (!accessToken) {
    return Response.json({ error: "missing_token" }, { status: 401 });
  }

  const profile = getMockUserProfile(accessToken);

  if (!profile) {
    return Response.json({ error: "invalid_token" }, { status: 401 });
  }

  return Response.json(profile);
}
