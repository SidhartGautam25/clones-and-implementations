import { AuthPages } from "../types.js";
export type SignInOptions = {
  redirectTo?: string;
} & Record<string, string>;
export type SignOutOptions = {
  redirectTo?: string;
};
export declare function createClientHelpers(pages?: AuthPages): {
  signIn: typeof signIn;
  signOut(options?: SignOutOptions): Promise<void>;
};
export declare function signIn(
  provider: string,
  options: SignInOptions
): Promise<
  | {
      ok: boolean;
      error: string;
      status: number;
    }
  | {
      ok: boolean;
      error: null;
      status: number;
    }
>;
export declare function signOut(options?: SignOutOptions): Promise<void>;
