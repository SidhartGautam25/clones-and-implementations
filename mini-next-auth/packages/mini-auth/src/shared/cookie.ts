const COOKIE_NAME = "mini-auth.session";

export function setSessionCookie(token: string, maxAge = 86400) {
  return `${COOKIE_NAME}=${token}; HttpOnly; Path=/; Max-Age=${maxAge}; SameSite=Lax`;
}

export function clearSessionCookie() {
  return `${COOKIE_NAME}=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax`;
}

export function getSessionFromCookie(cookieHeader: string | null) {
  return getCookie(cookieHeader, COOKIE_NAME);
}

export function getCookie(cookieHeader: string | null, name: string) {
  if (!cookieHeader) return null;

  const cookies = Object.fromEntries(
    cookieHeader.split(";").map((c) => {
      const trimmed = c.trim();
      const eq = trimmed.indexOf("=");
      if (eq === -1) return ["", ""];
      const key = trimmed.slice(0, eq);
      const value = trimmed.slice(eq + 1);
      return [key, value];
    })
  );

  return cookies[name] || null;
}

export function clearCookie(name: string) {
  return `${name}=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax`;
}
