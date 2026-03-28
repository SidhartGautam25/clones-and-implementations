import { MiniAuth } from "mini-auth";

export const { auth, handlers } = MiniAuth({
  secret: "super-secret",
});