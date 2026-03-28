import { MiniAuth } from "mini-auth";

const { middleware } = MiniAuth({
  secret: "super-secret",
});

export { middleware };

export const config = {
  matcher: ["/dashboard/:path*"],
};