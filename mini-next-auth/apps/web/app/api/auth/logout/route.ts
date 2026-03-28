// import { NextResponse } from "next/server";
// import { clearSessionCookie } from "mini-auth";

// export async function POST() {
//   const res = NextResponse.json({
//     message: "Logged out",
//   });

//   // clear cookie
//   res.headers.set("Set-Cookie", clearSessionCookie());

//   return res;
// }

// src/app/api/auth/logout/route.ts
import { handlers } from "@/lib/auth";

export const POST = handlers.logout;