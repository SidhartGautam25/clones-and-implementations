import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { auth } from "@/lib/auth";
import { LoginForm } from "./login-form";

export default async function LoginPage() {
  const h = await headers();
  const cookie = h.get("cookie") ?? "";
  const session = await auth(
    new Request("http://localhost", { headers: { cookie } })
  );

  if (session?.user) {
    redirect("/dashboard");
  }

  return <LoginForm />;
}
