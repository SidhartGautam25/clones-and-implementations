/*
flow of realm file

-> mini-keycloak service reads config/mini-keycloak/realm.json
-> it initializes issuer state
-> the frontend/admin/login pages fetch or render from the issuer’s 
   in-memory/persisted state
-> the app only talks to the issuer over HTTP


One very important detail:

-> after first boot, .data/mini-keycloak.json becomes the live persisted 
   issuer state
-> so changing realm.json later does not automatically override existing
   persisted data unless you remove/reset .data/mini-keycloak.json


also added these things

-> CRUD actions now redirect back to /admin with explicit success/error 
   messages
-> the admin page renders those flash messages at the top
-> create forms now behave more clearly as “create or update”
-> delete actions now ask for confirmation before submitting

*/