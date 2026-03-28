// import { NextResponse } from "next/server";
// import { auth } from "@/lib/auth";

// export async function GET() {
//   const session = await auth();

//   return NextResponse.json({
//     message: "Auth working",
//     session,
//   });
// }



import { NextResponse } from "next/server";
import { auth } from "@/lib/auth";

export async function GET(req: Request) {
  const session = await auth(req);

  return NextResponse.json({
    message: "Auth working",
    session,
  });
}