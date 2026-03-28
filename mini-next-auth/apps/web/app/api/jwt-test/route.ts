import { NextResponse } from "next/server";
import { createToken, verifyToken } from "mini-auth";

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

  const decoded = verifyToken(token, "super-secret");

  return NextResponse.json({
    token,
    decoded,
  });
}