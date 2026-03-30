import { getMockJwks } from "@/lib/mock-oidc";

export async function GET() {
  return Response.json(await getMockJwks());
}
