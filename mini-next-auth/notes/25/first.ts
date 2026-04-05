/*
In this step we are making realm.json more accurate , what i mean by this
is that pkce will be followed only when it is included into it



-> if you remove PKCE requirement from realm.json, the issuer will stop 
   enforcing PKCE for that client
-> if you keep it enabled, the issuer will require it
-> same idea now applies for nonce
-> scopes are also now controlled issuer-side


*/
/*


-> admin page at http://localhost:8080/admin can now add/update/delete users 
   and clients






*/