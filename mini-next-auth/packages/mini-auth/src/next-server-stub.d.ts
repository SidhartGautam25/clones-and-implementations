/** Minimal typings so `mini-auth` can compile without depending on Next's full type graph. */
declare module "next/server" {
  export class NextResponse extends Response {
    static next(): NextResponse;
    static redirect(url: string | URL, init?: number | ResponseInit): NextResponse;
  }
}
