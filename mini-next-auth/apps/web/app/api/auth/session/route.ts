// import { NextResponse } from "next/server";
// import { auth } from "@/lib/auth";

// export async function GET(req: Request) {
//   const session = await auth(req);

//   return NextResponse.json({
//     session,
//   });
// }


import { handlers } from "@/lib/auth";

export const GET = handlers.session;