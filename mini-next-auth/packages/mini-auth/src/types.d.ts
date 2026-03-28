export interface MiniAuthConfig {
    secret: string;
}
export interface User {
    id: string;
    email: string;
    role?: string;
}
export interface Session {
    user?: User;
}
//# sourceMappingURL=types.d.ts.map