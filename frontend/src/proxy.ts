import { NextResponse, type NextRequest } from "next/server";

/**
 * The console and the API share one origin, so the API never has to be exposed on its own.
 * Read at request time: a rewrite in next.config would freeze the backend address into the build.
 */
export function proxy(request: NextRequest) {
  const backend = process.env.CHAINWARD_API_URL ?? "http://127.0.0.1:8000";
  return NextResponse.rewrite(new URL(request.nextUrl.pathname + request.nextUrl.search, backend));
}

export const config = { matcher: "/api/:path*" };
