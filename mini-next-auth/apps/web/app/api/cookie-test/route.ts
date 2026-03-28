import { NextResponse } from "next/server";
import { createToken, setSessionCookie } from "mini-auth";

export async function GET() {
  const token = createToken(
    {
      user: {
        id: "1",
        email: "navneet@test.com",
      },
    },
    "super-secret"
  );

  const res = NextResponse.json({ message: "Cookie set" });

  res.headers.set("Set-Cookie", setSessionCookie(token));

  return res;
}