/*



added issuer-side login/session UX and admin visibility:

real issuer login flow in server.ts
   -> auth requests now redirect to an issuer login page when there is no 
      issuer session
   -> successful issuer login sets a realm session cookie, resumes the auth 
      transaction, and returns an auth code
   -> logout now clears the issuer session cookie too
-> login UI route in page.tsx
-> login submit route in route.ts
-> admin/overview page in page.tsx
-> multi-user demo realm config with passwords in keycloak.ts
-> login page link to inspect the issuer in login-form.tsx








*/