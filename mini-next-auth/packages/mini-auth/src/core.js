"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.MiniAuth = MiniAuth;
const types_1 = require("./types");
function MiniAuth(config) {
    const { secret } = config;
    // 🔹 internal state (hidden from user)
    const internal = {
        secret,
    };
    // 🔹 main function (like next-auth auth())
    async function auth() {
        console.log("Auth called with secret:", internal.secret);
        // later: read cookie → verify JWT → return session
        return null;
    }
    return {
        auth,
    };
}
//# sourceMappingURL=core.js.map