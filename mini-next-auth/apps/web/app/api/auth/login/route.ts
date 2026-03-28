// import { NextRequest, NextResponse } from "next/server";
// import { users } from "@/lib/users";
// import { createToken, setSessionCookie } from "mini-auth";

// export async function POST(req: NextRequest) {
//   const { email, password } = await req.json();

//   // 1. Validate user
//   const user = users.find(
//     (u) => u.email === email && u.password === password
//   );

//   if (!user) {
//     return NextResponse.json(
//       { error: "Invalid credentials" },
//       { status: 401 }
//     );
//   }

//   // 2. Create JWT
//   const token = createToken(
//     {
//       user: {
//         id: user.id,
//         email: user.email,
//         role: user.role,
//       },
//     },
//     "super-secret"
//   );

//   // 3. Set cookie
//   const res = NextResponse.json({
//     message: "Login successful",
//   });

//   res.headers.set("Set-Cookie", setSessionCookie(token));

//   return res;
// }

// src/app/api/auth/login/route.ts
import { handlers } from "@/lib/auth";

export const POST = handlers.login;